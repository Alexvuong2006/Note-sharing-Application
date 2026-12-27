# Script đóng gói và kiểm chứng bài nộp trên thư mục giải nén sạch (K11)
param(
    [string]$ArchiveName = "24120070-24120089-24120091.zip"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ZipPath = Join-Path $RepoRoot $ArchiveName

Write-Host "=== 1. Dong goi bai nop ($ArchiveName) ===" -ForegroundColor Cyan
& (Join-Path $PSScriptRoot "package.ps1") -ArchiveName $ArchiveName

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
try {
    $entries = $zip.Entries | Sort-Object FullName
    $backslashEntries = $entries | Where-Object { $_.FullName -like '*\*' } | ForEach-Object { $_.FullName }
    $normalized = $entries | ForEach-Object { $_.FullName -replace '\\', '/' }
    $pdfEntries = $normalized | Where-Object { $_ -like "project_02_report/*.pdf" }
    $draftEntries = $normalized | Where-Object { $_ -like "project_02_report/sections/*" }
    $dataEntries = $normalized | Where-Object { $_ -like "project_02_source/data/*" -or $_ -match '(^|/)(db\.json|session\.json|known_peers\.json)$' -or $_ -match '(^|/)project_02_source/(blobs|inbox)/' }
    $secretEntries = $normalized | Where-Object { $_ -match '(\.env$|\.db$|\.db-wal$|\.db-shm$|\.exe$|\.key$|\.key\.enc$|\.wasm$|(^|/)wasm_exec\.js$)' }
    $webIndex = $normalized | Where-Object { $_ -eq "project_02_source/web/index.html" }
    $webShare = $normalized | Where-Object { $_ -eq "project_02_source/web/js/share_ui.js" }
    $wasmMain = $normalized | Where-Object { $_ -eq "project_02_source/cmd/wasm/main_wasm.go" }

    if ($backslashEntries) { throw "File zip chua duong dan dung dau '\' khong chuan POSIX: $($backslashEntries[0..([Math]::Min(4,$backslashEntries.Count-1))] -join ', ')" }
    if (-not $pdfEntries)  { throw "Khong tim thay file *.pdf trong project_02_report/ cua file zip" }
    if ($draftEntries)     { throw "File zip van con chua thu muc nhap project_02_report/sections/" }
    if ($dataEntries)      { throw "File zip chua du lieu runtime server/client cam (data/, db.json, session.json...): $($dataEntries -join ', ')" }
    if ($secretEntries)    { throw "File zip chua tep cam (env/db/exe/key/wasm/wasm_exec.js): $($secretEntries -join ', ')" }
    foreach ($required in @("project_02_source/README.md", "project_02_source/vendor/modules.txt", "project_02_test/vendor/modules.txt")) {
        if ($normalized -notcontains $required) { throw "File zip thieu $required" }
    }
    if (-not $webIndex -or -not $webShare -or -not $wasmMain) { throw "File zip thieu ma nguon Web/WASM bat buoc" }

    $size = (Get-Item $ZipPath).Length
    $sha256 = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash
    Write-Host ("Kiem tra cau truc ZIP OK: {0} muc, {1} bytes, SHA-256={2}" -f $entries.Count, $size, $sha256) -ForegroundColor Green
} finally {
    $zip.Dispose()
}

Write-Host "`n=== 2. Giai nen sang thu muc sach, bien dich & chay test ===" -ForegroundColor Cyan
$CleanDir = Join-Path ([System.IO.Path]::GetTempPath()) ("noteshare_verify_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $CleanDir | Out-Null

# Cam tai thu vien tu mang: ban nop phai tu bien dich duoc bang vendor/
$OldGoProxy = $env:GOPROXY
$OldGoFlags = $env:GOFLAGS
$env:GOPROXY = "off"
$env:GOFLAGS = "-mod=vendor"
try {
    Expand-Archive -Path $ZipPath -DestinationPath $CleanDir -Force

    Push-Location (Join-Path $CleanDir "project_02_source")
    try {
        go vet ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        go build -o (Join-Path $CleanDir "server.exe") ./cmd/server
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        go build -o (Join-Path $CleanDir "client.exe") ./cmd/client
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $env:GOOS = "js"
        $env:GOARCH = "wasm"
        try {
            go vet ./cmd/wasm
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            go build -ldflags="-s -w" -o (Join-Path $CleanDir "noteshare_crypto.wasm") ./cmd/wasm
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Remove-Item Env:GOOS -ErrorAction SilentlyContinue
            Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
        }
    } finally {
        Pop-Location
    }

    Push-Location (Join-Path $CleanDir "project_02_test")
    try {
        go vet ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }

    & (Join-Path $CleanDir "project_02_test\run_tests.ps1")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`nKiem chung ban giai nen sach thanh cong 100%! San sang nop bai: $ZipPath" -ForegroundColor Green
} finally {
    $env:GOPROXY = $OldGoProxy
    $env:GOFLAGS = $OldGoFlags
    Remove-Item -Recurse -Force $CleanDir -ErrorAction SilentlyContinue
}
