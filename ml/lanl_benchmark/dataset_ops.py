"""
Reproducible LANL Cyber1 Dataset Operations: Integrity Verification, Contiguous
Block Extraction, and Parquet Subset Generation (`lanl_auth_features_v1`).

Replaces ad-hoc scratch scripts with documented, fail-closed library routines
while preserving exact block bounds, provenance, and schema invariants.
"""

from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .features import SUPPORTED_RETENTION_SECONDS
from .pipeline import LanlBlockSpec, build_lanl_block_parquet_dataset
from .schema import (
    LANL_MODEL_INPUT_COLUMNS,
    LANL_PROVENANCE_COLUMNS,
    LANL_SCHEMA_VERSION,
    get_lanl_pyarrow_schema,
)


@dataclass(frozen=True)
class LanlExtractBlockBounds:
    """Contiguous time-window slice specification for raw auth extraction."""

    name: str
    split_role: str
    extract_start: int
    eval_start: int
    eval_end: int

    def __post_init__(self) -> None:
        if self.eval_start - self.extract_start < SUPPORTED_RETENTION_SECONDS:
            raise ValueError(
                f"Block '{self.name}' warmup ({self.eval_start - self.extract_start}s) "
                f"< SUPPORTED_RETENTION_SECONDS ({SUPPORTED_RETENTION_SECONDS}s)"
            )
        if self.eval_end <= self.eval_start:
            raise ValueError(f"Block '{self.name}' eval_end ({self.eval_end}) must exceed eval_start ({self.eval_start})")


DEFAULT_PILOT_BLOCK_BOUNDS = LanlExtractBlockBounds(
    name="pilot_hour58",
    split_role="pilot",
    extract_start=208_800,
    eval_start=209_700,
    eval_end=212_400,
)

DEFAULT_SUBSET_BLOCK_BOUNDS: Tuple[LanlExtractBlockBounds, ...] = (
    LanlExtractBlockBounds(
        name="train_day8",
        split_role="train",
        extract_start=757_800,
        eval_start=759_600,
        eval_end=774_000,
    ),
    LanlExtractBlockBounds(
        name="val_day13",
        split_role="val",
        extract_start=1_161_000,
        eval_start=1_162_800,
        eval_end=1_180_800,
    ),
    LanlExtractBlockBounds(
        name="test_day29",
        split_role="test",
        extract_start=2_547_000,
        eval_start=2_548_800,
        eval_end=2_559_600,
    ),
)

DEFAULT_SUBSET_PARTITION_NAMES: Dict[str, str] = {
    "train_day8": "train_day8_h211_214",
    "val_day13": "val_day13_h323_327",
    "test_day29": "test_day29_h708_710",
}

ACCEPTED_LANL_MANIFEST_SHA256 = "f638bdc374cea96a01796730d0c9ca4cc84ccf0e546aaab3f363df371d9147ae"

LANL_CANONICAL_RAW_METADATA: Dict[str, Any] = {
    "auth_txt_gz_sha256": "9c6b0cc261b0edd19324f6fd1839743224938a7f644ed202ca70bd70a89bf672",
    "auth_txt_gz_bytes": 7_626_505_158,
    "huggingface_repo": "Taqui/lanl-cyber-datasets",
    "huggingface_revision_sha": "b0a7c62188277218cec435d492ebc3d9b3cadbef",
    "redteam_txt_gz_sha256": "606635837c684ad11e464075ecf97bc5df325ff7d7f64614d2d8c8af18051669",
    "redteam_txt_gz_bytes": 4_846,
    "redteam_origin": "https://csr.lanl.gov/data/cyber1/",
}


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1_048_576)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def extract_lanl_contiguous_blocks(
    auth_gz_path: Path,
    block_bounds: Sequence[LanlExtractBlockBounds],
    output_dir: Path,
    overwrite: bool = False,
    evidence_out_path: Optional[Path] = None,
    read_block_bytes: int = 16 * 1024 * 1024,
) -> Dict[str, Any]:
    """
    Streams compressed or plain 9-column LANL `auth` CSV once up to `max(eval_end)`
    using PyArrow CSV reading and extracts contiguous block `.csv.gz` slices atomically.
    Does NOT inflate multi-GB archives onto disk.
    """
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.csv as pacsv

    if not auth_gz_path.exists():
        raise FileNotFoundError(f"LANL auth input file not found: {auth_gz_path}")
    ordered_bounds = sorted(block_bounds, key=lambda b: b.extract_start)
    if not ordered_bounds:
        raise ValueError("block_bounds must not be empty")

    output_dir.mkdir(parents=True, exist_ok=True)
    final_paths = {b.name: output_dir / f"{b.name}.csv.gz" for b in ordered_bounds}
    tmp_paths = {b.name: output_dir / f".{b.name}.csv.gz.tmp" for b in ordered_bounds}

    if not overwrite:
        existing = [str(p) for p in final_paths.values() if p.exists()]
        if existing:
            raise FileExistsError(
                f"Refusing to overwrite existing extracted block(s) without overwrite=True: {existing}"
            )

    cols = ["time", "su", "du", "sc", "dc", "at", "lt", "ao", "outcome"]
    col_types = {c: (pa.int64() if c == "time" else pa.string()) for c in cols}
    ro = pacsv.ReadOptions(column_names=cols, block_size=read_block_bytes)
    po = pacsv.ParseOptions(delimiter=",")
    co = pacsv.ConvertOptions(column_types=col_types, strings_can_be_null=False)

    max_end = max(b.eval_end for b in ordered_bounds)
    counts = {b.name: 0 for b in ordered_bounds}
    handles = {
        b.name: gzip.open(tmp_paths[b.name], "wt", encoding="utf-8", newline="\n")
        for b in ordered_bounds
    }

    t0 = time.perf_counter()
    scanned = 0
    compression = "gzip" if auth_gz_path.suffix == ".gz" else None
    try:
        with pa.input_stream(str(auth_gz_path), compression=compression) as st:
            reader = pacsv.open_csv(st, read_options=ro, parse_options=po, convert_options=co)
            for batch in reader:
                n = batch.num_rows
                if n == 0:
                    continue
                scanned += n
                t_col = batch["time"]
                mm = pc.min_max(t_col).as_py()
                bmin, bmax = mm["min"], mm["max"]

                for b in ordered_bounds:
                    if bmax < b.extract_start or bmin >= b.eval_end:
                        continue
                    mask = pc.and_kleene(
                        pc.greater_equal(t_col, b.extract_start),
                        pc.less(t_col, b.eval_end),
                    )
                    if pc.any(mask).as_py():
                        sub = batch.filter(mask)
                        f = handles[b.name]
                        s_cols = [sub[c].to_pylist() for c in cols]
                        for vals in zip(*s_cols):
                            f.write(",".join(str(v) for v in vals) + "\n")
                        counts[b.name] += sub.num_rows

                if bmin >= max_end:
                    break
        for h in handles.values():
            h.close()
        handles.clear()
        for name, tmp_p in tmp_paths.items():
            tmp_p.replace(final_paths[name])
    except Exception:
        for h in handles.values():
            try:
                h.close()
            except Exception:
                pass
        for tmp_p in tmp_paths.values():
            if tmp_p.exists():
                tmp_p.unlink()
        raise

    dt = time.perf_counter() - t0
    summary = {
        "auth_input_path": str(auth_gz_path),
        "elapsed_seconds": round(dt, 3),
        "scanned_rows": scanned,
        "blocks": [
            {
                "name": b.name,
                "split_role": b.split_role,
                "extract_start": b.extract_start,
                "eval_start": b.eval_start,
                "eval_end": b.eval_end,
                "path": str(final_paths[b.name]),
                "bytes": final_paths[b.name].stat().st_size,
                "sha256": compute_file_sha256(final_paths[b.name]),
                "rows": counts[b.name],
            }
            for b in ordered_bounds
        ],
    }
    if evidence_out_path is not None:
        evidence_out_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def build_reproducible_lanl_subset(
    raw_blocks_dir: Path,
    redteam_path: Path,
    output_dir: Path,
    block_specs: Optional[Sequence[LanlBlockSpec]] = None,
    dataset_version: str = "1.0.0",
    chunk_size: int = 50_000,
    max_output_bytes: int = 2 * 1024**3,
    exclude_duplicates: bool = True,
    exclude_ambiguous_redteam_matches: bool = False,
    compute_line_hash: bool = False,
    min_embargo_seconds: int = 900,
    source_raw_metadata: Optional[Dict[str, Any]] = None,
    overwrite: bool = False,
    created_at_utc_override: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Reconstructs the typed Zstd Parquet partitions and manifest from extracted block `.csv.gz`
    inputs and `redteam.txt.gz` without relying on ignored scratch scripts.
    Fails closed when target outputs already exist unless `overwrite=True`.
    """
    if not redteam_path.exists():
        raise FileNotFoundError(f"Redteam annotation file not found: {redteam_path}")

    if block_specs is None:
        block_specs = [
            LanlBlockSpec(
                name=DEFAULT_SUBSET_PARTITION_NAMES[b.name],
                split_role=b.split_role,
                auth_gz_path=raw_blocks_dir / f"{b.name}.csv.gz",
                extract_start_t=b.extract_start,
                eval_start_t=b.eval_start,
                eval_end_t=b.eval_end,
                retention_seconds=SUPPORTED_RETENTION_SECONDS,
            )
            for b in DEFAULT_SUBSET_BLOCK_BOUNDS
        ]

    for spec in block_specs:
        if not spec.auth_gz_path.exists():
            raise FileNotFoundError(f"Required extracted block input missing: {spec.auth_gz_path}")

    manifest_path = output_dir / f"lanl_research_subset_v{dataset_version}.manifest.json"
    existing_parquets = [
        output_dir / f"{spec.name}_v{dataset_version}.parquet"
        for spec in block_specs
        if (output_dir / f"{spec.name}_v{dataset_version}.parquet").exists()
    ]
    if not overwrite and (manifest_path.exists() or existing_parquets):
        raise FileExistsError(
            f"Refusing to overwrite accepted dataset artifacts in {output_dir} without overwrite=True"
        )

    raw_meta = LANL_CANONICAL_RAW_METADATA if source_raw_metadata is None else source_raw_metadata
    return build_lanl_block_parquet_dataset(
        block_specs=block_specs,
        redteam_path=redteam_path,
        output_dir=output_dir,
        dataset_version=dataset_version,
        chunk_size=chunk_size,
        max_output_bytes=max_output_bytes,
        exclude_duplicates=exclude_duplicates,
        exclude_ambiguous_redteam_matches=exclude_ambiguous_redteam_matches,
        compute_line_hash=compute_line_hash,
        min_embargo_seconds=min_embargo_seconds,
        source_raw_metadata=raw_meta,
        created_at_utc_override=created_at_utc_override,
    )


def verify_accepted_lanl_dataset(
    processed_dir: Path,
    manifest_path: Optional[Path] = None,
    expected_manifest_sha256: Optional[str] = None,
    check_parquet_hashes: bool = True,
    check_parquet_schemas: bool = True,
) -> Dict[str, Any]:
    """
    Verifies manifest integrity, partition sizes, SHA-256 checksums, Arrow schemas,
    column order, embargo separation, and strict/inclusive label population counts.
    Never exposes test predictions or per-row test features.
    """
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    mpath = manifest_path or (processed_dir / "lanl_research_subset_v1.0.0.manifest.json")
    if not mpath.exists():
        raise FileNotFoundError(f"LANL dataset manifest not found: {mpath}")

    manifest_sha = compute_file_sha256(mpath)
    if expected_manifest_sha256 is not None and manifest_sha != expected_manifest_sha256:
        raise ValueError(
            f"Manifest SHA-256 mismatch for {mpath}: expected {expected_manifest_sha256}, got {manifest_sha}"
        )

    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != LANL_SCHEMA_VERSION:
        raise ValueError(
            f"Schema mismatch: expected {LANL_SCHEMA_VERSION}, got {manifest.get('schema_version')!r}"
        )
    recorded_cols = tuple(manifest.get("model_input_columns", ()))
    if recorded_cols != LANL_MODEL_INPUT_COLUMNS:
        raise ValueError("Manifest model_input_columns does not match LANL_MODEL_INPUT_COLUMNS")

    expected_schema = get_lanl_pyarrow_schema()
    partitions = manifest.get("partitions", [])
    if not partitions:
        raise ValueError("Manifest contains zero partitions")

    # Verify chronological separation across manifest partitions
    ordered_parts = sorted(partitions, key=lambda p: p["eval_start_t"])
    embargo_gaps: List[int] = []
    for i in range(1, len(ordered_parts)):
        gap = int(ordered_parts[i]["eval_start_t"]) - int(ordered_parts[i - 1]["eval_end_t"])
        if gap < SUPPORTED_RETENTION_SECONDS:
            raise ValueError(
                f"Embargo violation between {ordered_parts[i - 1]['name']} and "
                f"{ordered_parts[i]['name']}: {gap}s < {SUPPORTED_RETENTION_SECONDS}s"
            )
        embargo_gaps.append(gap)

    verified_partitions: List[Dict[str, Any]] = []
    strict_rows_total = 0
    strict_pos_total = 0
    inclusive_rows_total = 0
    inclusive_pos_total = 0
    ambiguous_total = 0

    for part in partitions:
        pq_file = processed_dir / part["output_parquet_file"]
        if not pq_file.exists():
            raise FileNotFoundError(f"Partition Parquet file missing: {pq_file}")

        actual_bytes = pq_file.stat().st_size
        expected_bytes = int(part["output_parquet_bytes"])
        if actual_bytes != expected_bytes:
            raise ValueError(
                f"Byte size mismatch for {pq_file.name}: expected {expected_bytes}, got {actual_bytes}"
            )

        actual_sha = compute_file_sha256(pq_file) if check_parquet_hashes else part["output_parquet_sha256"]
        if check_parquet_hashes and actual_sha != part["output_parquet_sha256"]:
            raise ValueError(
                f"Parquet SHA-256 mismatch for {pq_file.name}: "
                f"expected {part['output_parquet_sha256']}, got {actual_sha}"
            )

        pf = pq.ParquetFile(pq_file)
        actual_rows = pf.metadata.num_rows
        expected_rows = int(part["eval_rows_exported"])
        if actual_rows != expected_rows:
            raise ValueError(
                f"Row count mismatch for {pq_file.name}: expected {expected_rows}, got {actual_rows}"
            )

        if check_parquet_schemas:
            actual_schema = pf.schema_arrow
            if not actual_schema.equals(expected_schema, check_metadata=False):
                raise ValueError(
                    f"Parquet Arrow schema mismatch for {pq_file.name}: expected get_lanl_pyarrow_schema()"
                )

        # Aggregate-only label and ambiguity check (strict vs inclusive) without loading features
        lbl_tbl = pf.read(columns=["label", "is_ambiguous_match"])
        inc_pos = int(pc.sum(lbl_tbl["label"]).as_py() or 0)
        ambig_cnt = int(pc.sum(lbl_tbl["is_ambiguous_match"]).as_py() or 0)
        strict_mask = pc.invert(lbl_tbl["is_ambiguous_match"])
        strict_pos = int(pc.sum(pc.filter(lbl_tbl["label"], strict_mask)).as_py() or 0)
        strict_rows = actual_rows - ambig_cnt

        exp_inc_pos = int(part["label_distribution"]["1"])
        exp_ambig = int(part["ambiguous_matches_retained"])
        if inc_pos != exp_inc_pos:
            raise ValueError(f"Positive count mismatch for {pq_file.name}: {inc_pos} != {exp_inc_pos}")
        if ambig_cnt != exp_ambig:
            raise ValueError(f"Ambiguous count mismatch for {pq_file.name}: {ambig_cnt} != {exp_ambig}")

        strict_rows_total += strict_rows
        strict_pos_total += strict_pos
        inclusive_rows_total += actual_rows
        inclusive_pos_total += inc_pos
        ambiguous_total += ambig_cnt

        verified_partitions.append(
            {
                "name": part["name"],
                "split_role": part["split_role"],
                "file": pq_file.name,
                "path": str(pq_file),
                "bytes": actual_bytes,
                "sha256": actual_sha,
                "inclusive_rows": actual_rows,
                "inclusive_positives": inc_pos,
                "ambiguous_rows": ambig_cnt,
                "strict_rows": strict_rows,
                "strict_positives": strict_pos,
                "row_groups": pf.num_row_groups,
                "eval_start_t": int(part["eval_start_t"]),
                "eval_end_t": int(part["eval_end_t"]),
            }
        )

    return {
        "status": "VERIFIED",
        "manifest_path": str(mpath),
        "manifest_sha256": manifest_sha,
        "schema_version": LANL_SCHEMA_VERSION,
        "dataset_version": manifest.get("dataset_version"),
        "embargo_gaps_seconds": embargo_gaps,
        "strict_total_rows": strict_rows_total,
        "strict_total_positives": strict_pos_total,
        "inclusive_total_rows": inclusive_rows_total,
        "inclusive_total_positives": inclusive_pos_total,
        "ambiguous_total_rows": ambiguous_total,
        "partitions": verified_partitions,
        "provenance_columns_excluded_from_predictors": list(LANL_PROVENANCE_COLUMNS),
    }
