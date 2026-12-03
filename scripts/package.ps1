# Script đóng gói bài nộp theo cấu trúc Lab02.pdf (K11)
# Lưu ý: Kiểm tra lại thứ tự MSSV theo danh sách lớp trước khi nộp chính thức.
param(
    [string]$ArchiveName = "24120070-24120089-24120091.zip"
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

if (Test-Path $OutPath) {
    Remove-Item -Force $OutPath
}

$StagingDir = Join-Path ([System.IO.Path]::GetTempPath()) ("noteshare_pkg_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $StagingDir | Out-Null

try {
    foreach ($dir in $RequiredDirs) {
        Copy-Item -Recurse -Force (Join-Path $RepoRoot $dir) (Join-Path $StagingDir $dir)
    }
    # Loại bỏ dữ liệu tạm nếu có
    Get-ChildItem -Path $StagingDir -Recurse -Include "*.db","*.db-wal","*.db-shm","*.exe","*.out" | Remove-Item -Force -ErrorAction SilentlyContinue

    Compress-Archive -Path (Join-Path $StagingDir "*") -DestinationPath $OutPath -CompressionLevel Optimal
    Write-Host "Da dong goi thanh cong: $OutPath" -ForegroundColor Green
} finally {
    Remove-Item -Recurse -Force $StagingDir -ErrorAction SilentlyContinue
}
