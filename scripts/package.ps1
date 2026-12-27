# Script đóng gói bài nộp theo cấu trúc Lab02.pdf (K11)
# Lưu ý: Kiểm tra lại thứ tự MSSV theo danh sách lớp trước khi nộp chính thức.
param(
    [string]$ArchiveName = "24120070-24120089-24120091.zip",
    [switch]$IncludeDrafts,
    [switch]$AllowMissingPDF
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$OutPath = Join-Path $RepoRoot $ArchiveName

$RequiredDirs = @("project_02_source", "project_02_report", "project_02_test")
foreach ($dir in $RequiredDirs) {
    if (-not (Test-Path (Join-Path $RepoRoot $dir))) {
        throw "Thieu thu muc bat buoc: $dir"
    }
}

$PdfFiles = Get-ChildItem -Path (Join-Path $RepoRoot "project_02_report") -Filter "*.pdf" -File -ErrorAction SilentlyContinue
if (-not $PdfFiles -and -not $AllowMissingPDF) {
    throw "Chua tim thay file bao cao *.pdf trong project_02_report\. Hay hoan thanh M8 truoc khi dong goi nop bai (hoac truyen -AllowMissingPDF de dong goi thu)."
}

if (Test-Path $OutPath) {
    Remove-Item -Force $OutPath
}

$StagingDir = Join-Path ([System.IO.Path]::GetTempPath()) ("noteshare_pkg_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $StagingDir | Out-Null

try {
    foreach ($dir in $RequiredDirs) {
        Copy-Item -Recurse -Force (Join-Path $RepoRoot $dir) (Join-Path $StagingDir $dir)
    }

    # Theo quy dinh Lab02.pdf, project_02_report chi chua (cac) bao cao *.pdf
    if (-not $IncludeDrafts) {
        $DraftSections = Join-Path $StagingDir "project_02_report\sections"
        if (Test-Path $DraftSections) {
            Remove-Item -Recurse -Force $DraftSections
        }
    }

    # Loai bo du lieu runtime cua server (project_02_source/data/) neu nguoi dung tung chay thu local
    $RuntimeDataDir = Join-Path $StagingDir "project_02_source\data"
    if (Test-Path $RuntimeDataDir) {
        Remove-Item -Recurse -Force $RuntimeDataDir
    }

    # Kem thu vien ngoai trong vendor/ de nguoi cham bien dich duoc khi khong co mang.
    # Tao luc dong goi (khong commit) vi vendor/ cua project_02_test chua ban sao cua module noteshare.
    foreach ($module in @("project_02_test", "project_02_source")) {
        Push-Location (Join-Path $StagingDir $module)
        try {
            go mod vendor
            if ($LASTEXITCODE -ne 0) { throw "go mod vendor that bai trong $module" }
        } finally {
            Pop-Location
        }
    }

    # Loai bo du lieu tam / tep nhay cam / binary bien dich san neu co (bao gom artifact WASM build tu cmd/wasm)
    Get-ChildItem -Path $StagingDir -Recurse -File -Include "*.db","*.db-wal","*.db-shm","*.exe","*.out","*.test","*.wasm","wasm_exec.js",".env","*.env","*.key","*.key.enc","db.json","session.json","known_peers.json" | Remove-Item -Force -ErrorAction SilentlyContinue

    # Tao file ZIP chuan POSIX (dau '/') bang System.IO.Compression de giai nen dung tren Windows, macOS va Linux
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $StagingFull = (Resolve-Path $StagingDir).Path.TrimEnd('\', '/')
    $zip = [System.IO.Compression.ZipFile]::Open($OutPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $files = Get-ChildItem -Path $StagingFull -Recurse -File | Sort-Object FullName
        foreach ($file in $files) {
            $relPath = $file.FullName.Substring($StagingFull.Length + 1)
            $entryName = $relPath -replace '\\', '/'
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip,
                $file.FullName,
                $entryName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    } finally {
        $zip.Dispose()
    }
    Write-Host "Da dong goi thanh cong (POSIX '/' paths): $OutPath" -ForegroundColor Green
} finally {
    Remove-Item -Recurse -Force $StagingDir -ErrorAction SilentlyContinue
}
