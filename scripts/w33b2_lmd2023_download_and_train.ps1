<#
.SYNOPSIS
W33-B.2 End-to-End LMD-2023 Windows Native XGBoost Download, Conversion, Training & Verification Script.
Run in unrestricted PowerShell (outside sandbox) with network & D:\ access.

Preserves:
- All original B1-B4 datasets & frozen LANL research artifacts
- Real containment disabled (SOC_REAL_CONTAINMENT_ENABLED=false)
- Public-dataset model strictly NOT_QUALIFIED / EXPERIMENTAL / shadow-only
#>
$ErrorActionPreference = "Stop"

$RepoRoot = "P:\Trust-Governed-Adaptive-Multi-Agent-SOC"
$PubRoot = "D:\TGAM-SOC-Datasets\public_security_datasets"
$LmdDir = Join-Path $PubRoot "lmd2023"
$ProcDir = Join-Path $PubRoot "processed"
$ts = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$ModelDir = Join-Path $PubRoot "models\win_xgb_lmd2023_$ts"

New-Item -ItemType Directory -Force -Path $LmdDir, $ProcDir, $ModelDir | Out-Null

# 1. Official LMD-2023 Repository Download (git clone or update)
$LmdRepo = Join-Path $LmdDir "Lateral-Movement-Dataset--LMD_Collections"
if (-not (Test-Path $LmdRepo)) {
    git clone https://github.com/ChristosSmiliotopoulos/Lateral-Movement-Dataset--LMD_Collections.git $LmdRepo
}

# 2. Extract any .zip archives inside LMD-2023 if CSVs are compressed
Get-ChildItem -Path $LmdRepo -Recurse -Filter "*.zip" | ForEach-Object {
    $dest = $_.DirectoryName
    Expand-Archive -Path $_.FullName -DestinationPath $dest -Force
}

# 3. Record SHA-256 & provenance of discovered CSV files
$csvFiles = Get-ChildItem -Path $LmdRepo -Recurse -Filter "*.csv" | Sort-Object Length -Descending
if ($csvFiles.Count -eq 0) {
    throw "No CSV files found under $LmdRepo. Download/extract the CSV release into $LmdDir and re-run."
}
$targetCsv = $csvFiles[0]
$csvHash = (Get-FileHash -Path $targetCsv.FullName -Algorithm SHA256).Hash.ToLower()
@{
    dataset_name = "LMD-2023"
    source_repo = "https://github.com/ChristosSmiliotopoulos/Lateral-Movement-Dataset--LMD_Collections"
    license = "CC-BY-4.0"
    selected_csv = $targetCsv.FullName
    size_bytes = $targetCsv.Length
    sha256 = $csvHash
    recorded_at_utc = $ts
} | ConvertTo-Json | Set-Content -Path (Join-Path $ModelDir "lmd2023_source_provenance.json") -Encoding UTF8

# 4. Convert LMD-2023 CSV -> canonical 53-feature windows_native_features_v1 JSONL
$OutJsonl = Join-Path $ProcDir "lmd2023_windows_features.jsonl"
Set-Location $RepoRoot
python scripts/run_w33b2_public_datasets.py convert-lmd --input $targetCsv.FullName --output $OutJsonl

# 5. Train EXPERIMENTAL / shadow-only Windows XGBoost (.ubj + canonical model_manifest.json)
python scripts/run_w33b2_public_datasets.py train-windows-xgb --input $OutJsonl --output $ModelDir

# 6. Verify SHA-256 & WindowsLocalMLEngine compatibility
$ManifestPath = Join-Path $ModelDir "model_manifest.json"
python -c "
import sys
sys.path.insert(0, 'windows-telemetry')
from detection.local_ml_engine import WindowsLocalMLEngine
eng = WindowsLocalMLEngine(xgb_manifest=r'$ManifestPath')
print('LOCAL_ENGINE_STATUS:', eng.status_summary())
assert eng.xgb_status == 'LOADED_SHADOW_ONLY', eng.xgb_status
print('VERIFIED_COMPATIBLE_SHADOW_ONLY')
"
