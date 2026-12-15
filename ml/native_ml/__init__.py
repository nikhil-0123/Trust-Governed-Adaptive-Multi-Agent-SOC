"""
TGAM-SOC Phase 3D Native Cross-Platform Machine Learning Package (Windows & Ubuntu).

Strictly isolated from frozen Phase 3C-LANL (`ml/lanl_benchmark/`).
"""

from .capture_workflow import (
    CAPTURE_WORKFLOW_VERSION,
    collect_source_provenance,
    compute_source_fingerprint_sha256,
    load_physical_sessions,
    run_physical_capture_workflow,
)
from .collection_acceptance import (
    PHYSICAL_ACCEPTANCE_CLASSES,
    PhysicalSessionSpec,
    build_physical_acceptance_manifest,
)
from .export_adapter import (
    adapt_endpoint_record_to_normalized_contract,
    backup_sqlite_readonly,
    load_endpoint_exports_readonly,
)
from .features import (
    UBUNTU_NATIVE_AVAILABILITY_COLUMNS,
    UBUNTU_NATIVE_CONTEXT_COLUMNS,
    UBUNTU_NATIVE_FEATURE_COLUMNS,
    UBUNTU_NATIVE_MODEL_INPUT_COLUMNS,
    UBUNTU_NATIVE_SCHEMA_VERSION,
    WINDOWS_NATIVE_AVAILABILITY_COLUMNS,
    WINDOWS_NATIVE_CONTEXT_COLUMNS,
    WINDOWS_NATIVE_FEATURE_COLUMNS,
    WINDOWS_NATIVE_MODEL_INPUT_COLUMNS,
    WINDOWS_NATIVE_SCHEMA_VERSION,
    UbuntuNativeFeatureExtractor,
    UbuntuNativeFeatureVector,
    WindowsNativeFeatureExtractor,
    WindowsNativeFeatureVector,
    create_native_extractor,
    get_schema_spec,
    redact_linux_cmdline,
    redact_sensitive_cli,
)
from .metrics_util import (
    get_process_memory_mb,
    measure_inference_profile,
)
from .models_iforest import (
    IsolationForestConfig,
    IsolationForestTrainResult,
    train_native_isolation_forest,
    train_native_isolation_forest_from_export,
)
from .models_xgb import (
    NativeXGBoostConfig,
    NativeXGBoostTrainResult,
    train_native_xgboost,
    train_native_xgboost_from_export,
)
from .qualification import (
    LabelCategory,
    NativeDatasetRecord,
    NativeScenarioLabel,
    QualificationPolicy,
    QualificationReport,
    QualificationStatus,
    audit_actual_repo_collections,
    build_native_dataset,
    chronological_split_native,
    qualify_native_dataset,
    records_to_feature_matrix,
)
from .registry import (
    ArtifactIntegrityError,
    LifecycleState,
    NativeModelRegistry,
    VerifiedLoadedModel,
    evaluate_drift_and_review_gate,
    sign_manifest_hmac,
)

__all__ = [
    "CAPTURE_WORKFLOW_VERSION",
    "collect_source_provenance",
    "compute_source_fingerprint_sha256",
    "adapt_endpoint_record_to_normalized_contract",
    "backup_sqlite_readonly",
    "load_endpoint_exports_readonly",
    "load_physical_sessions",
    "run_physical_capture_workflow",
    "PHYSICAL_ACCEPTANCE_CLASSES",
    "PhysicalSessionSpec",
    "build_physical_acceptance_manifest",
    "get_process_memory_mb",
    "measure_inference_profile",
    "WINDOWS_NATIVE_SCHEMA_VERSION",
    "WINDOWS_NATIVE_CONTEXT_COLUMNS",
    "WINDOWS_NATIVE_FEATURE_COLUMNS",
    "WINDOWS_NATIVE_AVAILABILITY_COLUMNS",
    "WINDOWS_NATIVE_MODEL_INPUT_COLUMNS",
    "WindowsNativeFeatureVector",
    "WindowsNativeFeatureExtractor",
    "redact_sensitive_cli",
    "UBUNTU_NATIVE_SCHEMA_VERSION",
    "UBUNTU_NATIVE_CONTEXT_COLUMNS",
    "UBUNTU_NATIVE_FEATURE_COLUMNS",
    "UBUNTU_NATIVE_AVAILABILITY_COLUMNS",
    "UBUNTU_NATIVE_MODEL_INPUT_COLUMNS",
    "UbuntuNativeFeatureVector",
    "UbuntuNativeFeatureExtractor",
    "redact_linux_cmdline",
    "get_schema_spec",
    "create_native_extractor",
    "LabelCategory",
    "QualificationStatus",
    "NativeScenarioLabel",
    "NativeDatasetRecord",
    "QualificationPolicy",
    "QualificationReport",
    "build_native_dataset",
    "chronological_split_native",
    "qualify_native_dataset",
    "records_to_feature_matrix",
    "audit_actual_repo_collections",
    "IsolationForestConfig",
    "IsolationForestTrainResult",
    "train_native_isolation_forest",
    "train_native_isolation_forest_from_export",
    "NativeXGBoostConfig",
    "NativeXGBoostTrainResult",
    "train_native_xgboost",
    "train_native_xgboost_from_export",
    "ArtifactIntegrityError",
    "LifecycleState",
    "VerifiedLoadedModel",
    "NativeModelRegistry",
    "evaluate_drift_and_review_gate",
    "sign_manifest_hmac",
]
