"""
Shared CPU, OS Process RSS Memory, Cold/Warm Inference Latency Distribution,
and Throughput Measurement Utilities for Phase 3D Native ML Pipelines.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import sys
import time
from typing import Any, Callable, Dict, List

import numpy as np


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def get_process_memory_mb() -> Dict[str, float]:
    """
    Measure actual OS process resident memory (Working Set / Peak Working Set)
    including native C++ libraries (XGBoost, NumPy/BLAS, scikit-learn),
    rather than Python tracemalloc heap allocations alone.
    """
    if sys.platform == "win32":
        try:
            psapi = ctypes.WinDLL("psapi")
            kernel32 = ctypes.WinDLL("kernel32")
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_PROCESS_MEMORY_COUNTERS),
                wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            handle = kernel32.GetCurrentProcess()
            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return {
                    "rss_mb": round(counters.WorkingSetSize / (1024.0 * 1024.0), 4),
                    "peak_rss_mb": round(counters.PeakWorkingSetSize / (1024.0 * 1024.0), 4),
                }
        except Exception:
            pass

    if os.path.isfile("/proc/self/status"):
        try:
            rss_kb = 0.0
            hwm_kb = 0.0
            with open("/proc/self/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        rss_kb = float(line.split()[1])
                    elif line.startswith("VmHWM:"):
                        hwm_kb = float(line.split()[1])
            return {
                "rss_mb": round(rss_kb / 1024.0, 4),
                "peak_rss_mb": round((hwm_kb or rss_kb) / 1024.0, 4),
            }
        except Exception:
            pass

    return {"rss_mb": 0.0, "peak_rss_mb": 0.0}


def measure_inference_profile(
    score_fn: Callable[[np.ndarray], np.ndarray],
    X: np.ndarray,
    artifact_size_bytes: int,
) -> Dict[str, Any]:
    """
    Benchmark cold single-record inference, per-record warm latency distribution
    (p50/p95/p99/max in ms), batch throughput (rows/s), CPU time, and process RSS.
    """
    n = int(len(X))
    if n == 0:
        mem = get_process_memory_mb()
        return {
            "artifact_size_bytes": int(artifact_size_bytes),
            "cold_single_latency_ms": 0.0,
            "warm_per_record_ms": {"mean": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0},
            "batch_throughput_rows_per_sec": 0.0,
            "batch_wall_ms": 0.0,
            "batch_cpu_ms": 0.0,
            "process_rss_mb": mem["rss_mb"],
            "process_peak_rss_mb": mem["peak_rss_mb"],
        }

    # Cold single-record call (first row)
    t_cold0 = time.perf_counter()
    _ = score_fn(X[:1])
    cold_ms = (time.perf_counter() - t_cold0) * 1000.0

    # Warm per-record distribution (cap loop iterations cleanly at 250 samples)
    per_row_ms: List[float] = []
    sample_count = min(n, 250)
    for idx in range(sample_count):
        t0 = time.perf_counter()
        _ = score_fn(X[idx : idx + 1])
        per_row_ms.append((time.perf_counter() - t0) * 1000.0)

    arr_ms = np.asarray(per_row_ms, dtype=np.float64)

    # Full batch wall + CPU timing
    cpu_0 = time.process_time()
    wall_0 = time.perf_counter()
    _ = score_fn(X)
    wall_s = max(time.perf_counter() - wall_0, 1e-9)
    cpu_s = max(time.process_time() - cpu_0, 0.0)
    mem = get_process_memory_mb()

    return {
        "artifact_size_bytes": int(artifact_size_bytes),
        "cold_single_latency_ms": round(cold_ms, 6),
        "warm_per_record_ms": {
            "mean": round(float(np.mean(arr_ms)), 6),
            "p50": round(float(np.percentile(arr_ms, 50)), 6),
            "p95": round(float(np.percentile(arr_ms, 95)), 6),
            "p99": round(float(np.percentile(arr_ms, 99)), 6),
            "max": round(float(np.max(arr_ms)), 6),
        },
        "batch_throughput_rows_per_sec": round(float(n / wall_s), 2),
        "batch_wall_ms": round(wall_s * 1000.0, 6),
        "batch_cpu_ms": round(cpu_s * 1000.0, 6),
        "process_rss_mb": mem["rss_mb"],
        "process_peak_rss_mb": mem["peak_rss_mb"],
    }
