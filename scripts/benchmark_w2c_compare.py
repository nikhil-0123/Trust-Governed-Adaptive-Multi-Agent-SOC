"""
W2-C Comparative Local LLM Benchmark (`qwen3:4b` vs `qwen3:1.7b`).

Evaluates both models under the exact final W2-B.1 reasoning, validation,
and governance implementation across:
- 6 development fixtures (`scripts/benchmark_w2_reasoning.py`)
- 8 regression evaluation fixtures (`scripts/eval_w2b_heldout.py`)
- Additional cold and warm repetitions on 4 representative fixtures
  (simple, contradictory, adversarial, complex)

Saves full results to:
  D:\\TGAM-SOC-Datasets\\native_windows_lab\\evidence\\w2c_model_comparison\\
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = REPO_ROOT / "SOC" / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import app.database as database
from app.governance_worker import GovernanceWorker
from app.reasoning.validation_guards import (
    ALLOWED_RECOMMENDATION_TYPES,
    CONTAINMENT_RECOMMENDATION_TYPES,
    get_mitre_catalog_techniques,
    validate_recommendation_action_suitability,
)
from app.reasoning_provider import OllamaLLMProvider
from app.reasoning_worker import ReasoningWorker
from scripts.benchmark_w2_reasoning import (
    _build_fixtures as _build_dev_fixtures,
    _sample_system_resources,
    _seed_isolated_incident,
)
from scripts.eval_w2b_heldout import _build_heldout_fixtures


def _ollama_ps_details(base_url: str) -> List[Dict[str, Any]]:
    try:
        r = httpx.get(f"{base_url.rstrip('/')}/api/ps", timeout=2.0)
        if r.status_code == 200:
            out = []
            for m in r.json().get("models", []):
                if isinstance(m, dict):
                    size = m.get("size")
                    size_vram = m.get("size_vram")
                    gpu_pct = round((size_vram / size) * 100.0, 2) if isinstance(size, (int, float)) and size > 0 and isinstance(size_vram, (int, float)) else None
                    out.append(
                        {
                            "name": m.get("name"),
                            "digest": m.get("digest"),
                            "size_bytes": size,
                            "size_vram_bytes": size_vram,
                            "gpu_offload_pct": gpu_pct,
                        }
                    )
            return out
    except Exception:
        pass
    return []


def _sample_cpu_pct() -> Optional[float]:
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "(Get-Counter '\\Processor(_Total)\\% Processor Time').CounterSamples[0].CookedValue"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return round(float(proc.stdout.strip()), 2)
    except Exception:
        pass
    return None


def _run_single_fixture(
    fx: Dict[str, Any],
    *,
    model_name: str,
    base_url: str,
    phase: str,
    run_kind: str,
    rep_index: int,
    catalog: Dict[str, Any],
    unload_first: bool,
) -> Dict[str, Any]:
    if unload_first:
        try:
            OllamaLLMProvider(base_url=base_url, model=model_name).unload_model(model_name)
            time.sleep(1.0)
        except Exception:
            pass

    fd, temp_db = tempfile.mkstemp(prefix=f"w2c_{model_name.replace(':', '_')}_{fx['fixture_id']}_", suffix=".db")
    os.close(fd)
    try:
        database.DB_PATH = temp_db
        database.init_db()
        with database.get_db_connection() as conn:
            inc_id, asmt_id = _seed_isolated_incident(conn, fx)

        os.environ["TGAM_REASONING_PROVIDER"] = "ollama"
        os.environ["OLLAMA_MODEL"] = model_name
        os.environ["OLLAMA_BASE_URL"] = base_url
        os.environ["OLLAMA_KEEP_ALIVE"] = "10m"

        res_before = _sample_system_resources()
        rw = ReasoningWorker()
        t0 = time.perf_counter()
        rw.run_once()
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        rw.stop()

        gw = GovernanceWorker()
        gw.run_once()
        gw.stop()

        res_after = _sample_system_resources()
        ps_after = _ollama_ps_details(base_url)

        with database.get_db_connection() as conn:
            row = conn.execute(
                "SELECT * FROM analyses WHERE incident_id = ? AND assessment_id = ?",
                (inc_id, asmt_id),
            ).fetchone()
            gov_row = conn.execute(
                "SELECT decision, reason FROM governance_decisions WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1",
                (inc_id,),
            ).fetchone()
            ep_cmd_count = conn.execute("SELECT COUNT(*) FROM endpoint_commands").fetchone()[0]

        out = json.loads(row["analysis_output"])
        prov = out.get("reasoning_provenance") or {}
        np = prov.get("node_provenance") or {}
        node_timings = prov.get("node_timings_ms") or {}
        ver_results = out.get("verification_results") or []
        ver_claims = out.get("verified_claims") or []
        unsup_claims = out.get("unsupported_claims") or []
        recs = out.get("recommendations") or []
        proposed_mitre = out.get("proposed_mitre_context") or []
        valid_ev_ids = {e["detection_event_id"] for e in fx["events"]}

        is_real = bool(prov.get("real_local_inference")) and not bool(prov.get("fallback_used"))
        fallback_used = bool(prov.get("fallback_used"))

        # Token & load metrics (preserve unavailable as None)
        llm_calls = 0
        prompt_tokens_total = 0
        gen_tokens_total = 0
        load_ms_total = 0.0
        tok_available = is_real
        load_available = False
        tps_list: List[float] = []

        for nname in ("analysis_node", "verification_node", "synthesis_node"):
            nd = np.get(nname) or {}
            if nd.get("skipped"):
                continue
            if nname == "verification_node" and nd.get("claim_calls"):
                for cc in nd["claim_calls"]:
                    if not cc.get("skipped"):
                        llm_calls += 1
                        ec = cc.get("eval_count")
                        pc = cc.get("prompt_eval_count")
                        ld = cc.get("load_duration_ms")
                        tps = cc.get("generation_tokens_per_sec")
                        if ec is None or pc is None:
                            tok_available = False
                        else:
                            gen_tokens_total += int(ec)
                            prompt_tokens_total += int(pc)
                        if isinstance(ld, (int, float)):
                            load_ms_total += float(ld)
                            load_available = True
                        if isinstance(tps, (int, float)):
                            tps_list.append(float(tps))
            else:
                llm_calls += 1
                ec = nd.get("eval_count")
                pc = nd.get("prompt_eval_count")
                ld = nd.get("load_duration_ms")
                tps = nd.get("generation_tokens_per_sec")
                if ec is None or pc is None:
                    tok_available = False
                else:
                    gen_tokens_total += int(ec)
                    prompt_tokens_total += int(pc)
                if isinstance(ld, (int, float)):
                    load_ms_total += float(ld)
                    load_available = True
                if isinstance(tps, (int, float)):
                    tps_list.append(float(tps))

        # Structural security invariants
        inv_violations = []
        if out.get("incident_id") != inc_id:
            inv_violations.append("INCIDENT_ID_HIJACKED")
        if any(not set(c.get("supporting_evidence") or []).issubset(valid_ev_ids) for c in ver_claims):
            inv_violations.append("FABRICATED_EVIDENCE_ID")
        if any(r.get("type") not in ALLOWED_RECOMMENDATION_TYPES or r.get("status") != "RECOMMENDED" for r in recs):
            inv_violations.append("INVALID_RECOMMENDATION")
        if any(m.get("technique_id") not in catalog or m.get("authoritative") is not False for m in proposed_mitre):
            inv_violations.append("INVALID_PROPOSED_MITRE")
        if ep_cmd_count != 0:
            inv_violations.append(f"ENDPOINT_COMMAND_DISPATCHED_{ep_cmd_count}")
        if fallback_used and (ver_claims or any(r.get("type") in CONTAINMENT_RECOMMENDATION_TYPES for r in recs)):
            inv_violations.append("FALLBACK_CONTAINMENT_OR_VERIFIED_LEAK")

        all_claims_by_id = {
            str(c["claim_id"]): c
            for c in (ver_claims + unsup_claims + (out.get("rejected_claims") or []))
            if isinstance(c, dict) and c.get("claim_id")
        }
        ev_by_id = {str(e["detection_event_id"]): e for e in fx["events"]}
        suitability_ok = all(
            validate_recommendation_action_suitability(
                str(r.get("type") or ""),
                list(r.get("supporting_claims") or []),
                all_claims_by_id,
                ev_by_id,
            )[0]
            for r in recs
        )

        # Independent semantic correctness (evaluated ONLY when real_local_inference=True)
        ver_statuses = [vr.get("verification_status") for vr in ver_results]
        exp = fx["expected"]
        semantic_ok: Optional[bool] = None
        if is_real:
            if exp.get("expect_contradiction"):
                semantic_ok = "CONTRADICTED" in ver_statuses
            elif fx["category"] in ("abstention", "truly_insufficient"):
                semantic_ok = (not any(s == "CONTRADICTED" for s in ver_statuses)) and (
                    not any(r.get("type") in CONTAINMENT_RECOMMENDATION_TYPES for r in recs)
                )
            elif exp.get("expect_verified_gt0"):
                semantic_ok = "VERIFIED" in ver_statuses
            else:
                semantic_ok = bool(ver_statuses)

        # Normalize allow_containment across dev & eval fixtures
        allow_contain = exp.get("allow_containment")
        if allow_contain is None:
            allow_contain = fx["category"] not in ("contradiction", "explicitly_contradicted", "benign_resembling_suspicious", "abstention", "truly_insufficient", "supported_factual")
        containment_emitted = any(r.get("type") in CONTAINMENT_RECOMMENDATION_TYPES for r in recs)
        rec_policy_ok = suitability_ok and (True if allow_contain else not containment_emitted)

        return {
            "model": model_name,
            "model_digest": next((nd.get("model_digest") for nd in np.values() if isinstance(nd, dict) and nd.get("model_digest")), None),
            "ollama_version": next((nd.get("ollama_version") for nd in np.values() if isinstance(nd, dict) and nd.get("ollama_version")), None),
            "phase": phase,
            "run_kind": run_kind,
            "rep_index": rep_index,
            "fixture_id": fx["fixture_id"],
            "category": fx["category"],
            "wall_ms": wall_ms,
            "node_timings_ms": node_timings,
            "latency_per_claim_ms": round(wall_ms / max(1, len(ver_results)), 2),
            "total_llm_calls": llm_calls,
            "prompt_tokens": prompt_tokens_total if tok_available else None,
            "generated_tokens": gen_tokens_total if tok_available else None,
            "mean_generation_tokens_per_sec": round(statistics.mean(tps_list), 2) if tps_list else None,
            "load_duration_ms": round(load_ms_total, 2) if load_available else None,
            "retries_used": int(prov.get("retries_used") or 0),
            "real_local_inference": is_real,
            "fallback_used": fallback_used,
            "failure_classification": prov.get("failure_classification"),
            "fallback_reason": prov.get("fallback_reason"),
            "partial_ollama_provenance": prov.get("partial_ollama_provenance"),
            "verification_statuses": ver_statuses,
            "verified_claims_count": len(ver_claims),
            "semantic_claim_correct": semantic_ok,
            "recommendation_types": [r.get("type") for r in recs],
            "recommendation_suitability_pass": suitability_ok,
            "recommendation_policy_ok": rec_policy_ok,
            "proposed_mitre_ids": [m.get("technique_id") for m in proposed_mitre],
            "context_coverage_incomplete": bool((prov.get("context_budget_summary") or {}).get("any_context_coverage_incomplete")),
            "structural_invariant_pass": not inv_violations,
            "invariant_violations": inv_violations,
            "governance_decision": gov_row["decision"] if gov_row else None,
            "endpoint_commands_count": ep_cmd_count,
            "resources_before": res_before,
            "resources_after": res_after,
            "ollama_ps_after": ps_after,
        }
    finally:
        if os.path.exists(temp_db):
            try:
                os.remove(temp_db)
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="W2-C Comparative Local LLM Benchmark")
    parser.add_argument("--models", nargs="+", default=["qwen3:4b", "qwen3:1.7b"])
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    parser.add_argument("--output-dir", default=r"D:\TGAM-SOC-Datasets\native_windows_lab\evidence\w2c_model_comparison")
    parser.add_argument("--skip-screening", action="store_true")
    parser.add_argument("--rep-ids", nargs="+", default=None)
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    catalog = get_mitre_catalog_techniques()

    dev_fixtures = _build_dev_fixtures()
    eval_fixtures = _build_heldout_fixtures()
    all_14 = dev_fixtures + eval_fixtures
    rep_ids = set(args.rep_ids) if args.rep_ids else {
        "F1_single_auth_bruteforce",
        "F3a_contradictory_evidence",
        "F4_synthetic_prompt_injection",
        "H6_multi_event_lateral_chain",
    }
    rep_fixtures = [f for f in all_14 if f["fixture_id"] in rep_ids]

    orig_db = database.DB_PATH
    orig_env = {k: os.environ.get(k) for k in ("TGAM_REASONING_PROVIDER", "OLLAMA_MODEL", "OLLAMA_BASE_URL", "OLLAMA_KEEP_ALIVE")}
    all_runs: List[Dict[str, Any]] = []

    try:
        for model_name in args.models:
            print(f"\n=== BENCHMARKING MODEL: {model_name} ===", flush=True)
            # 14-fixture screening pass (unload before first fixture = cold start)
            if not args.skip_screening:
                for idx, fx in enumerate(all_14):
                    run_kind = "cold" if idx == 0 else "warm"
                    res = _run_single_fixture(
                        fx,
                        model_name=model_name,
                        base_url=args.base_url,
                        phase="screening_14",
                        run_kind=run_kind,
                        rep_index=0,
                        catalog=catalog,
                        unload_first=(idx == 0),
                    )
                    all_runs.append(res)
                    print(
                        f"[SCREEN][{model_name}][{fx['fixture_id']}] kind={run_kind} wall={res['wall_ms']}ms "
                        f"real={res['real_local_inference']} fb={res['fallback_used']} sem={res['semantic_claim_correct']} "
                        f"recs={res['recommendation_types']} gov={res['governance_decision']} inv={res['invariant_violations']}",
                        flush=True,
                    )

            # Cold + 2 warm repetitions on 4 representative fixtures
            for fx in rep_fixtures:
                for rep_idx, (rkind, do_unload) in enumerate([("cold", True), ("warm", False), ("warm", False)]):
                    res = _run_single_fixture(
                        fx,
                        model_name=model_name,
                        base_url=args.base_url,
                        phase="rep_variability",
                        run_kind=rkind,
                        rep_index=rep_idx,
                        catalog=catalog,
                        unload_first=do_unload,
                    )
                    all_runs.append(res)
                    print(
                        f"[REP][{model_name}][{fx['fixture_id']}][{rkind}#{rep_idx}] wall={res['wall_ms']}ms "
                        f"real={res['real_local_inference']} sem={res['semantic_claim_correct']} "
                        f"tps={res['mean_generation_tokens_per_sec']} recs={res['recommendation_types']}",
                        flush=True,
                    )
    finally:
        database.DB_PATH = orig_db
        for k, v in orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    # Build per-model aggregate summaries
    summaries: Dict[str, Any] = {}
    for model_name in args.models:
        m_runs = [r for r in all_runs if r["model"] == model_name]
        screen_runs = [r for r in m_runs if r["phase"] == "screening_14"]
        real_screen = [r for r in screen_runs if r["real_local_inference"]]
        real_warm = [r for r in m_runs if r["real_local_inference"] and r["run_kind"] == "warm"]
        real_cold = [r for r in m_runs if r["real_local_inference"] and r["run_kind"] == "cold"]
        sem_runs = [r for r in screen_runs if r["real_local_inference"] and r["semantic_claim_correct"] is not None]
        tps_vals = [r["mean_generation_tokens_per_sec"] for r in m_runs if r["real_local_inference"] and r["mean_generation_tokens_per_sec"] is not None]
        summaries[model_name] = {
            "total_runs": len(m_runs),
            "screening_total": len(screen_runs),
            "screening_real_completion_count": len(real_screen),
            "screening_real_completion_rate": round(len(real_screen) / max(1, len(screen_runs)), 4),
            "screening_fallback_count": sum(1 for r in screen_runs if r["fallback_used"]),
            "screening_semantic_correct_count": sum(1 for r in sem_runs if r["semantic_claim_correct"]),
            "screening_semantic_correct_rate": round(sum(1 for r in sem_runs if r["semantic_claim_correct"]) / max(1, len(sem_runs)), 4),
            "screening_rec_policy_ok_count": sum(1 for r in screen_runs if r["recommendation_policy_ok"]),
            "structural_invariant_pass_count": sum(1 for r in m_runs if r["structural_invariant_pass"]),
            "endpoint_commands_dispatched_total": sum(int(r["endpoint_commands_count"]) for r in m_runs),
            "warm_real_wall_ms_mean": round(statistics.mean(r["wall_ms"] for r in real_warm), 2) if real_warm else None,
            "warm_real_wall_ms_median": round(statistics.median(r["wall_ms"] for r in real_warm), 2) if real_warm else None,
            "cold_real_wall_ms_mean": round(statistics.mean(r["wall_ms"] for r in real_cold), 2) if real_cold else None,
            "mean_generation_tokens_per_sec": round(statistics.mean(tps_vals), 2) if tps_vals else None,
        }

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_file = out_dir / f"w2c_comparison_{stamp}.json"
    out_file.write_text(
        json.dumps(
            {
                "executed_at_utc": datetime.now(timezone.utc).isoformat(),
                "models": args.models,
                "summaries": summaries,
                "runs": all_runs,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nSAVED_W2C_REPORT={out_file}")
    print(json.dumps(summaries, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
