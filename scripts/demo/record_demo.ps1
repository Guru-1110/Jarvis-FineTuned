# Reproducible demo asset generator wrapper for Windows PowerShell.
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Push-Location $RepoRoot
try {
    uv run --no-sync python scripts/demo/record_demo.py
}
finally {
    Pop-Location
}
