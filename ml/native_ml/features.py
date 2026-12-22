"""
Shared loader exposing canonical Phase 3D native feature extractors directly from
windows-telemetry/ and ubuntu-telemetry/ without namespace collision, guaranteeing
100% online/offline feature parity.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from types import ModuleType
from typing import Any, Dict, Mapping, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_isolated_module(module_alias: str, file_path: Path) -> ModuleType:
    if module_alias in sys.modules:
        return sys.modules[module_alias]
    spec = importlib.util.spec_from_file_location(module_alias, str(file_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load feature module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_alias] = mod
    spec.loader.exec_module(mod)
    return mod


_win_mod = _load_isolated_module(
    "tgam_win_native_features",
    _REPO_ROOT / "windows-telemetry" / "detection" / "native_features.py",
)
_ubu_mod = _load_isolated_module(
    "tgam_ubu_native_features",
    _REPO_ROOT / "ubuntu-telemetry" / "detection" / "native_features.py",
)

WINDOWS_NATIVE_SCHEMA_VERSION: str = _win_mod.WINDOWS_NATIVE_SCHEMA_VERSION
WINDOWS_NATIVE_EXTRACTOR_VERSION: str = _win_mod.WINDOWS_NATIVE_EXTRACTOR_VERSION
DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION: str = _win_mod.DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION
WINDOWS_NATIVE_CONTEXT_COLUMNS: Tuple[str, ...] = _win_mod.WINDOWS_NATIVE_CONTEXT_COLUMNS
WINDOWS_NATIVE_FEATURE_COLUMNS: Tuple[str, ...] = _win_mod.WINDOWS_NATIVE_FEATURE_COLUMNS
WINDOWS_NATIVE_AVAILABILITY_COLUMNS: Tuple[str, ...] = _win_mod.WINDOWS_NATIVE_AVAILABILITY_COLUMNS
WINDOWS_NATIVE_MODEL_INPUT_COLUMNS: Tuple[str, ...] = _win_mod.WINDOWS_NATIVE_MODEL_INPUT_COLUMNS
WINDOWS_NATIVE_VALUE_KEYS: Tuple[str, ...] = _win_mod.WINDOWS_NATIVE_VALUE_KEYS
ALLOWED_UNAVAILABLE_REASONS = _win_mod.ALLOWED_UNAVAILABLE_REASONS
WindowsNativeFeatureVector = _win_mod.WindowsNativeFeatureVector
WindowsNativeFeatureExtractor = _win_mod.WindowsNativeFeatureExtractor
build_windows_native_extractor_revision = _win_mod.build_windows_native_extractor_revision
compute_windows_observation_id = _win_mod.compute_windows_observation_id
sort_windows_events_deterministically = _win_mod.sort_windows_events_deterministically
validate_native_feature_types_and_invariants = _win_mod.validate_native_feature_types_and_invariants
redact_sensitive_cli = _win_mod.redact_sensitive_cli

UBUNTU_NATIVE_SCHEMA_VERSION: str = _ubu_mod.UBUNTU_NATIVE_SCHEMA_VERSION
UBUNTU_NATIVE_EXTRACTOR_VERSION: str = _ubu_mod.UBUNTU_NATIVE_EXTRACTOR_VERSION
DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION: str = _ubu_mod.DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION
UBUNTU_NATIVE_CONTEXT_COLUMNS: Tuple[str, ...] = _ubu_mod.UBUNTU_NATIVE_CONTEXT_COLUMNS
UBUNTU_NATIVE_FEATURE_COLUMNS: Tuple[str, ...] = _ubu_mod.UBUNTU_NATIVE_FEATURE_COLUMNS
UBUNTU_NATIVE_AVAILABILITY_COLUMNS: Tuple[str, ...] = _ubu_mod.UBUNTU_NATIVE_AVAILABILITY_COLUMNS
UBUNTU_NATIVE_MODEL_INPUT_COLUMNS: Tuple[str, ...] = _ubu_mod.UBUNTU_NATIVE_MODEL_INPUT_COLUMNS
UbuntuNativeFeatureVector = _ubu_mod.UbuntuNativeFeatureVector
UbuntuNativeFeatureExtractor = _ubu_mod.UbuntuNativeFeatureExtractor
build_ubuntu_native_extractor_revision = _ubu_mod.build_ubuntu_native_extractor_revision
compute_ubuntu_observation_id = _ubu_mod.compute_ubuntu_observation_id
validate_ubuntu_native_feature_types_and_invariants = _ubu_mod.validate_ubuntu_native_feature_types_and_invariants
redact_linux_cmdline = _ubu_mod.redact_linux_cmdline


def get_schema_spec(os_name: str) -> Tuple[str, Tuple[str, ...]]:
    """Return canonical (schema_version, ordered_feature_columns) for 'windows' or 'ubuntu'."""
    norm = os_name.strip().lower()
    if norm == "windows":
        return WINDOWS_NATIVE_SCHEMA_VERSION, WINDOWS_NATIVE_MODEL_INPUT_COLUMNS
    if norm in ("ubuntu", "linux"):
        return UBUNTU_NATIVE_SCHEMA_VERSION, UBUNTU_NATIVE_MODEL_INPUT_COLUMNS
    raise ValueError(f"Unsupported native ML OS '{os_name}'; expected 'windows' or 'ubuntu'")


def create_native_extractor(os_name: str, **kwargs: Any):
    """Instantiate the canonical feature extractor for 'windows' or 'ubuntu'."""
    norm = os_name.strip().lower()
    if norm == "windows":
        return WindowsNativeFeatureExtractor(**kwargs)
    if norm in ("ubuntu", "linux"):
        return UbuntuNativeFeatureExtractor(**kwargs)
    raise ValueError(f"Unsupported native ML OS '{os_name}'; expected 'windows' or 'ubuntu'")


def get_extractor_revision(os_name: str) -> Optional[str]:
    """Return canonical extractor revision digest for 'windows' or 'ubuntu'."""
    norm = os_name.strip().lower()
    if norm == "windows":
        return DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION
    if norm in ("ubuntu", "linux"):
        return DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION
    raise ValueError(f"Unsupported native ML OS '{os_name}'; expected 'windows' or 'ubuntu'")
