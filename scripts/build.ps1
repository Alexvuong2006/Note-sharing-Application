# Script biên dịch Note-Sharing Application (Windows PowerShell)
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$SourceDir = Join-Path $RepoRoot "project_02_source"
$BinDir = Join-Path $RepoRoot "bin"

if (-not (Test-Path $BinDir)) {
    New-Item -ItemType Directory -Path $BinDir | Out-Null
}

Write-Host "Dang bien dich server va client..." -ForegroundColor Cyan
Push-Location $SourceDir
try {
    go build -o (Join-Path $BinDir "server.exe") ./cmd/server
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    go build -o (Join-Path $BinDir "client.exe") ./cmd/client
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "Bien dich thanh cong:" -ForegroundColor Green
Write-Host "  - $BinDir\server.exe"
Write-Host "  - $BinDir\client.exe"
