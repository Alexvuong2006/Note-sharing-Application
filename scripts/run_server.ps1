# Script chạy server cho môi trường phát triển cục bộ (Windows PowerShell)
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $RepoRoot ".env"

if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#")) {
            $parts = $line.Split("=", 2)
            if ($parts.Length -eq 2) {
                [Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim(), "Process")
            }
        }
    }
}

if (-not $env:SERVER_ADDR) { $env:SERVER_ADDR = "127.0.0.1:8080" }
if (-not $env:DATA_DIR)    { $env:DATA_DIR    = Join-Path $RepoRoot "data" }
if (-not $env:AUTH_PEPPER) {
    Write-Warning "AUTH_PEPPER chua duoc thiet lap; dang dung gia tri tam cho dev."
    $env:AUTH_PEPPER = "dev-only-pepper-please-set-env-in-production-32bytes"
}
if (-not $env:JWT_SECRET) {
    Write-Warning "JWT_SECRET chua duoc thiet lap; dang dung gia tri tam cho dev."
    $env:JWT_SECRET = "dev-only-jwt-secret-please-set-env-in-production-32b"
}

$ServerBin = Join-Path $RepoRoot "bin\server.exe"
if (-not (Test-Path $ServerBin)) {
    & (Join-Path $PSScriptRoot "build.ps1")
}

Write-Host "Khoi chay server tai http://$($env:SERVER_ADDR) (DATA_DIR=$($env:DATA_DIR))..." -ForegroundColor Green
& $ServerBin
