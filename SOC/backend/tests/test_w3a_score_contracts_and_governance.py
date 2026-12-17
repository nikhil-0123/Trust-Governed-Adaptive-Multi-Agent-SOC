import copy
import json
import math
import os
import sqlite3
import tempfile
import unittest

import app.database as database
from app.assessment import AssessmentConfigError, AssessmentEngine
from app.governance import GovernancePolicyEngine


class TestW3AAssessmentContracts(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.engine = AssessmentEngine()

    def tearDown(self):
        self.conn.close()
        os.close(self.fd)
        os.unlink(self.db_path)

    def _setup_incident(self, incident_id: str, max_severity: str = "LOW") -> None:
        now = "2026-12-17T00:00:00Z"
        self.conn.execute(
            """
            INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status)
            VALUES (?, ?, ?, ?, ?, ?, 'OPEN')
            """,
            (incident_id, now, now, now, now, max_severity),
        )
        self.conn.commit()

    def _add_event(self, incident_id: str, event_id: str, confidence=0.8, raw_data=None) -> None:
        if raw_data is None:
            data_str = json.dumps({"detection_event_id": event_id, "confidence": confidence})
        else:
            data_str = raw_data
        self.conn.execute(
            "INSERT INTO events (detection_event_id, data) VALUES (?, ?)",
            (event_id, data_str),
        )
        self.conn.execute(
            "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
            (incident_id, event_id),
        )
        self.conn.commit()

    def _add_mitre(self, incident_id: str, technique_id: str) -> None:
        self.conn.execute(
            """
            INSERT INTO threat_context (context_id, incident_id, technique_id, technique_name, tactic, mitre_version, mapping_method)
            VALUES (?, ?, ?, 'Tech', 'Execution', 'v15.0', 'catalog')
            """,
            (f"ctx_{incident_id}_{technique_id}", incident_id, technique_id),
        )
        self.conn.commit()

    def _engine_with_override(self, mutator) -> tuple[AssessmentEngine, str]:
        cfg = copy.deepcopy(self.engine.config)
        mutator(cfg)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(cfg, f)
            tmp_path = f.name
        return AssessmentEngine(tmp_path), tmp_path

    def test_empty_evidence_returns_insufficient_data(self):
        self._setup_incident("inc_empty", "HIGH")
        status = self.engine.process_incident(self.conn, "inc_empty")
        self.assertEqual(status, "INSUFFICIENT_DATA")
        row = self.conn.execute("SELECT * FROM assessments WHERE incident_id = 'inc_empty'").fetchone()
        self.assertIsNone(row["trust_score"])
        self.assertIsNone(row["risk_score"])
        snap = json.loads(row["input_snapshot"])
        self.assertIn("NO_ELIGIBLE_PRIMARY_EVIDENCE", snap["missingness_reasons"])

    def test_missing_and_malformed_confidence_fail_closed_without_clamping(self):
        # 1. All missing confidence -> INSUFFICIENT_DATA
        self._setup_incident("inc_missing_conf", "MEDIUM")
        self._add_event("inc_missing_conf", "ev_miss_1", raw_data=json.dumps({"detection_event_id": "ev_miss_1"}))
        status = self.engine.process_incident(self.conn, "inc_missing_conf")
        self.assertEqual(status, "INSUFFICIENT_DATA")

        # 2. Malformed confidences (bool, >1, <0, string, NaN, Inf) are NOT clamped into trustworthy values
        self._setup_incident("inc_bad_only", "MEDIUM")
        bad_payloads = [
            ("ev_bool", json.dumps({"detection_event_id": "ev_bool", "confidence": True})),
            ("ev_gt1", json.dumps({"detection_event_id": "ev_gt1", "confidence": 1.5})),
            ("ev_lt0", json.dumps({"detection_event_id": "ev_lt0", "confidence": -0.2})),
            ("ev_str", json.dumps({"detection_event_id": "ev_str", "confidence": "0.9"})),
            ("ev_nan", '{"detection_event_id": "ev_nan", "confidence": NaN}'),
            ("ev_inf", '{"detection_event_id": "ev_inf", "confidence": Infinity}'),
        ]
        for eid, payload in bad_payloads:
            self._add_event("inc_bad_only", eid, raw_data=payload)
        self.assertEqual(self.engine.process_incident(self.conn, "inc_bad_only"), "INSUFFICIENT_DATA")
        snap = json.loads(
            self.conn.execute("SELECT input_snapshot FROM assessments WHERE incident_id = 'inc_bad_only'").fetchone()["input_snapshot"]
        )
        self.assertEqual(snap["valid_confidence_count"], 0)
        self.assertEqual(snap["invalid_confidence_count"], len(bad_payloads))
        self.assertIn("INVALID_DETECTOR_CONFIDENCE", snap["missingness_reasons"])

        # 3. Valid confidence alongside invalid one excludes invalid without clamping
        self._setup_incident("inc_mixed_conf", "LOW")
        self._add_event("inc_mixed_conf", "ev_valid", confidence=0.6)
        self._add_event("inc_mixed_conf", "ev_gt1_mix", confidence=2.5)
        self.assertEqual(self.engine.process_incident(self.conn, "inc_mixed_conf"), "COMPLETED")
        row = self.conn.execute("SELECT trust_score, input_snapshot FROM assessments WHERE incident_id = 'inc_mixed_conf'").fetchone()
        snap_mix = json.loads(row["input_snapshot"])
        self.assertEqual(snap_mix["valid_confidence_count"], 1)
        self.assertEqual(snap_mix["invalid_confidence_count"], 1)
        expected_e_vol = 1.0 - math.exp(-0.1 * 2)
        expected_trust = 0.5 * expected_e_vol + 0.5 * 0.6
        self.assertAlmostEqual(row["trust_score"], expected_trust, places=9)

    def test_duplicate_evidence_does_not_inflate_event_count(self):
        self._setup_incident("inc_dup", "LOW")
        self._add_event("inc_dup", "ev_dup_1", confidence=0.8)
        # Insert duplicate link row if schema permits
        try:
            self.conn.execute(
                "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES ('inc_dup', 'ev_dup_1', 'PRIMARY_DETECTION')"
            )
            self.conn.commit()
        except sqlite3.IntegrityError:
            pass
        self.engine.process_incident(self.conn, "inc_dup")
        snap = json.loads(
            self.conn.execute("SELECT input_snapshot FROM assessments WHERE incident_id = 'inc_dup'").fetchone()["input_snapshot"]
        )
        self.assertEqual(snap["detection_event_count"], 1)

    def test_unknown_severity_raises(self):
        self._setup_incident("inc_bad_sev", "EXTREME")
        self._add_event("inc_bad_sev", "ev_s1", confidence=0.8)
        with self.assertRaises(ValueError):
            self.engine.process_incident(self.conn, "inc_bad_sev")

    def test_invalid_config_weights_rejected(self):
        invalid_mutations = [
            lambda c: c["evidence_quality"].update({"volume_weight": 0.7, "confidence_weight": 0.7}),
            lambda c: c["evidence_quality"].update({"volume_weight": -0.1, "confidence_weight": 1.1}),
            lambda c: c["evidence_quality"].update({"volume_weight": True, "confidence_weight": 0.0}),
            lambda c: c["feature_normalization"].update({"mitre_context_uplift_beta": 1.2}),
            lambda c: c["feature_normalization"].update({"evidence_volume_k_factor": 0.0}),
            lambda c: c["categorical_normalization"]["severity"].update({"LOW": 0.9, "MEDIUM": 0.5}),
            lambda c: c.update({"formula_version": "unknown_v99"}),
        ]
        for mut in invalid_mutations:
            cfg = copy.deepcopy(self.engine.config)
            mut(cfg)
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
                json.dump(cfg, f)
                path = f.name
            try:
                with self.assertRaises(AssessmentConfigError):
                    AssessmentEngine(path)
            finally:
                os.unlink(path)

    def test_risk_v2_boundaries_monotonicity_and_critical_behavior(self):
        # Monotonicity across severity S and MITRE distinct count d (including saturation d=4..10)
        severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        tech_pool = ["T1059", "T1082", "T1033", "T1087", "T1018"]
        grid = {}
        for sev in severities:
            grid[sev] = []
            for d in range(len(tech_pool) + 1):
                inc_id = f"inc_mono_{sev}_{d}"
                self._setup_incident(inc_id, sev)
                self._add_event(inc_id, f"ev_{inc_id}", confidence=0.9)
                for tid in tech_pool[:d]:
                    self._add_mitre(inc_id, tid)
                self.engine.process_incident(self.conn, inc_id)
                row = self.conn.execute("SELECT risk_score, risk_explanation, input_snapshot FROM assessments WHERE incident_id = ?", (inc_id,)).fetchone()
                r = row["risk_score"]
                expl = json.loads(row["risk_explanation"])
                snap = json.loads(row["input_snapshot"])
                self.assertGreaterEqual(r, 0.0)
                self.assertLessEqual(r, 1.0)
                self.assertGreaterEqual(r, expl["normalized_S"])
                if d == 0:
                    self.assertEqual(snap["mitre_availability"], "UNAVAILABLE")
                    self.assertAlmostEqual(r, expl["normalized_S"])
                else:
                    self.assertEqual(snap["mitre_availability"], "AVAILABLE")
                if sev == "CRITICAL":
                    self.assertAlmostEqual(r, 1.0)
                grid[sev].append(r)

        # Non-decreasing in d for each severity
        for sev in severities:
            for i in range(len(tech_pool)):
                self.assertGreaterEqual(grid[sev][i + 1], grid[sev][i])

        # Non-decreasing in severity for each d
        for d in range(len(tech_pool) + 1):
            for s_idx in range(len(severities) - 1):
                self.assertGreaterEqual(grid[severities[s_idx + 1]][d], grid[severities[s_idx]][d])

    def test_beta_c_sensitivity_and_legacy_v1_distinction(self):
        self._setup_incident("inc_sens", "MEDIUM")  # S = 0.5
        self._add_event("inc_sens", "ev_sens", confidence=0.8)
        self._add_mitre("inc_sens", "T1059")
        self._add_mitre("inc_sens", "T1082")  # C = min(1.0, 2 * 0.3) = 0.6

        expected_by_beta = {
            0.0: 0.5,
            0.25: 0.575,
            0.5: 0.65,
            0.75: 0.725,
            1.0: 0.8,
        }
        prev_r = -1.0
        for beta, expected_r in expected_by_beta.items():
            eng, tmp_path = self._engine_with_override(
                lambda c, b=beta: c["feature_normalization"].update({"mitre_context_uplift_beta": b})
            )
            try:
                eng.process_incident(self.conn, "inc_sens")
                row = self.conn.execute(
                    "SELECT risk_score, formula_version FROM assessments WHERE incident_id = 'inc_sens' ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(row["formula_version"], "severity_anchored_v2")
                self.assertAlmostEqual(row["risk_score"], expected_r, places=9)
                self.assertGreaterEqual(row["risk_score"], prev_r)
                prev_r = row["risk_score"]
            finally:
                os.unlink(tmp_path)

        # Historical linear_weighted_v1 remains distinguishable and yields (0.5 + 0.6)/2 = 0.55
        eng_v1, tmp_v1 = self._engine_with_override(
            lambda c: c.update({"formula_version": "linear_weighted_v1", "config_version": "v1.0-experimental"})
        )
        try:
            eng_v1.process_incident(self.conn, "inc_sens")
            rows = self.conn.execute(
                "SELECT formula_version, risk_score FROM assessments WHERE incident_id = 'inc_sens' ORDER BY rowid ASC"
            ).fetchall()
            self.assertEqual(rows[0]["formula_version"], "severity_anchored_v2")
            self.assertEqual(rows[-1]["formula_version"], "linear_weighted_v1")
            self.assertAlmostEqual(rows[-1]["risk_score"], 0.55, places=9)
        finally:
            os.unlink(tmp_v1)


class TestW3AGovernanceHardening(unittest.TestCase):
    def setUp(self):
        cfg_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "governance_config.json")
        with open(cfg_path, "r", encoding="utf-8") as f:
            self.config = json.load(f)
        self.engine = GovernancePolicyEngine(self.config)
        self.base_analysis = {
            "status": "COMPLETED",
            "recommendations": [{"type": "BLOCK_SOURCE", "reason": "Test", "supporting_claims": ["c1"]}],
            "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
            "authoritative_mitre_context": [],
            "uncertainty": {"overall_confidence": 0.9},
            "_server_confidence_calibration": {"is_calibrated": True, "calibrator_version": "test-cal-v1"},
        }
        self.base_assessment = {
            "status": "COMPLETED",
            "trust_score": 0.85,
            "risk_score": 0.25,
            "input_snapshot": {"confidence_coverage": 1.0, "confidence_coverage_complete": True},
        }

    def test_high_risk_high_trust_escalates_never_rejects(self):
        self.base_assessment["risk_score"] = 1.0
        self.base_assessment["trust_score"] = 0.95
        dec = self.engine.evaluate(self.base_analysis, self.base_assessment, "LOW")
        self.assertEqual(dec.decision, "HUMAN_APPROVAL")

    def test_high_risk_low_trust_rejects_on_low_trust(self):
        self.base_assessment["risk_score"] = 1.0
        self.base_assessment["trust_score"] = 0.1
        dec = self.engine.evaluate(self.base_analysis, self.base_assessment, "CRITICAL")
        self.assertEqual(dec.decision, "REJECT")
        self.assertIn("Trust score", dec.reason)

    def test_missing_non_finite_or_out_of_range_scores_hold(self):
        bad_assessments = [
            {"status": "COMPLETED", "trust_score": None, "risk_score": 0.2},
            {"status": "COMPLETED", "trust_score": 0.8, "risk_score": None},
            {"status": "COMPLETED", "risk_score": 0.2},
            {"status": "COMPLETED", "trust_score": 0.8},
            {"status": "COMPLETED", "trust_score": float("nan"), "risk_score": 0.2},
            {"status": "COMPLETED", "trust_score": 0.8, "risk_score": float("inf")},
            {"status": "COMPLETED", "trust_score": 1.2, "risk_score": 0.2},
            {"status": "COMPLETED", "trust_score": 0.8, "risk_score": -0.1},
            {"status": "COMPLETED", "trust_score": True, "risk_score": 0.2},
        ]
        for ass in bad_assessments:
            dec = self.engine.evaluate(self.base_analysis, ass, "LOW")
            self.assertEqual(dec.decision, "HOLD")

    def test_missing_overall_confidence_blocks_auto_approve(self):
        for bad_unc in ({}, {"description": "no numeric conf"}, {"overall_confidence": None}, {"overall_confidence": float("nan")}):
            analysis = copy.deepcopy(self.base_analysis)
            analysis["uncertainty"] = bad_unc
            dec = self.engine.evaluate(analysis, self.base_assessment, "LOW")
            self.assertEqual(dec.decision, "HUMAN_APPROVAL")

    def test_partially_verified_and_contradicted_enforced(self):
        a_part = copy.deepcopy(self.base_analysis)
        a_part["verification_results"][0]["verification_status"] = "PARTIALLY_VERIFIED"
        self.assertEqual(self.engine.evaluate(a_part, self.base_assessment, "LOW").decision, "HUMAN_APPROVAL")

        a_contra = copy.deepcopy(self.base_analysis)
        a_contra["verification_results"][0]["verification_status"] = "CONTRADICTED"
        self.assertEqual(self.engine.evaluate(a_contra, self.base_assessment, "LOW").decision, "REJECT")

    def test_config_cannot_weaken_mandatory_invariants(self):
        for bad_key, bad_val in (
            ("CONTRADICTED", "HOLD"),
            ("UNVERIFIED", "AUTO_APPROVE"),
            ("INSUFFICIENT_EVIDENCE", "HUMAN_APPROVAL"),
            ("PARTIALLY_VERIFIED", "AUTO_APPROVE"),
        ):
            cfg = copy.deepcopy(self.config)
            cfg["verification_policy"][bad_key] = bad_val
            with self.assertRaises(ValueError):
                GovernancePolicyEngine(cfg)

        cfg_sev = copy.deepcopy(self.config)
        cfg_sev["severity_policy"]["CRITICAL"] = "AUTO_APPROVE"
        with self.assertRaises(ValueError):
            GovernancePolicyEngine(cfg_sev)

    def test_production_mock_and_automatic_fallback_hold(self):
        analysis_fb = copy.deepcopy(self.base_analysis)
        analysis_fb["reasoning_provenance"] = {
            "requested_provider": "ollama",
            "provider_type": "mock_fallback",
            "fallback_used": True,
            "real_local_inference": False,
        }
        self.assertEqual(self.engine.evaluate(analysis_fb, self.base_assessment, "LOW").decision, "HOLD")

        old_mode = os.environ.get("EXECUTION_MODE")
        os.environ["EXECUTION_MODE"] = "PRODUCTION"
        try:
            analysis_mock = copy.deepcopy(self.base_analysis)
            analysis_mock["reasoning_provenance"] = {
                "requested_provider": "mock",
                "provider_type": "mock",
                "fallback_used": False,
                "real_local_inference": False,
            }
            self.assertEqual(self.engine.evaluate(analysis_mock, self.base_assessment, "LOW").decision, "HOLD")
        finally:
            if old_mode is None:
                os.environ.pop("EXECUTION_MODE", None)
            else:
                os.environ["EXECUTION_MODE"] = old_mode


if __name__ == "__main__":
    unittest.main()
