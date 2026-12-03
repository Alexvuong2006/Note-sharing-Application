# Chạy toàn bộ unit test và integration test (Windows PowerShell)
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$SourceDir = Join-Path $RepoRoot "project_02_source"
$TestDir = Join-Path $RepoRoot "project_02_test"

Write-Host "=== 1. Unit tests (project_02_source) ===" -ForegroundColor Cyan
Push-Location $SourceDir
try {
    go test -v ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "`n=== 2. Integration tests (project_02_test) ===" -ForegroundColor Cyan
Push-Location $TestDir
try {
    go test -v ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "`nTat ca test deu PASS!" -ForegroundColor Green
