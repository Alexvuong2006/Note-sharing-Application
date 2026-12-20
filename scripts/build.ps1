# Script biên dịch Note-Sharing Application (Windows PowerShell)
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$SourceDir = Join-Path $RepoRoot "project_02_source"
$BinDir = Join-Path $RepoRoot "bin"
$WasmOutDir = Join-Path $SourceDir "web\wasm"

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

    # Bien dich WebAssembly (GOOS=js GOARCH=wasm) neu cmd/wasm da co
    $WasmCmdDir = Join-Path $SourceDir "cmd\wasm"
    if (Test-Path $WasmCmdDir) {
        if (-not (Test-Path $WasmOutDir)) {
            New-Item -ItemType Directory -Force -Path $WasmOutDir | Out-Null
        }
        $prevGOOS = $env:GOOS
        $prevGOARCH = $env:GOARCH
        try {
            $env:GOOS = "js"
            $env:GOARCH = "wasm"
            Write-Host "Dang bien dich WebAssembly (noteshare_crypto.wasm)..." -ForegroundColor Cyan
            go build -ldflags="-s -w" -o (Join-Path $WasmOutDir "noteshare_crypto.wasm") ./cmd/wasm
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            $env:GOOS = $prevGOOS
            $env:GOARCH = $prevGOARCH
        }

        $goroot = (go env GOROOT).Trim()
        $wasmExecCandidates = @(
            (Join-Path $goroot "lib\wasm\wasm_exec.js"),
            (Join-Path $goroot "misc\wasm\wasm_exec.js")
        )
        $wasmExecSrc = $wasmExecCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
        if (-not $wasmExecSrc) {
            throw "Khong tim thay wasm_exec.js trong GOROOT=$goroot"
        }
        Copy-Item -Force $wasmExecSrc (Join-Path $WasmOutDir "wasm_exec.js")
        Write-Host "  - $WasmOutDir\noteshare_crypto.wasm" -ForegroundColor Green
        Write-Host "  - $WasmOutDir\wasm_exec.js" -ForegroundColor Green
    }
} finally {
    Pop-Location
}

Write-Host "Bien dich thanh cong:" -ForegroundColor Green
Write-Host "  - $BinDir\server.exe"
Write-Host "  - $BinDir\client.exe"
