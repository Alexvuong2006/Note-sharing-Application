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

    # Loai bo du lieu tam / binary bien dich san neu co (bao gom artifact WASM build tu cmd/wasm)
    Get-ChildItem -Path $StagingDir -Recurse -Include "*.db","*.db-wal","*.db-shm","*.exe","*.out","*.test","*.wasm","wasm_exec.js" | Remove-Item -Force -ErrorAction SilentlyContinue

    Compress-Archive -Path (Join-Path $StagingDir "*") -DestinationPath $OutPath -CompressionLevel Optimal
    Write-Host "Da dong goi thanh cong: $OutPath" -ForegroundColor Green
} finally {
    Remove-Item -Recurse -Force $StagingDir -ErrorAction SilentlyContinue
}
