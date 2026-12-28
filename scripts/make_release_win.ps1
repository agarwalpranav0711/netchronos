# Builds the embedded-UI NetChronos Windows MSVC x86_64 release zip + SHA256SUMS.
param(
  [string]$Version = "v0.1.0-rc1"
)
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$env:TEMP = "D:\tmp"
$env:TMP = "D:\tmp"

Push-Location (Join-Path $Root "web")
try {
  npm ci
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm run typecheck
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm test
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm run build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}

Push-Location $Root
try {
  cargo build --release -p nc-app --bin netchronos
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  $TargetBase = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root "target" }
  $DistDir = Join-Path $TargetBase "dist"
  $StageName = "netchronos-$Version-x86_64-windows-msvc"
  $StageDir = Join-Path $DistDir $StageName
  $ZipPath = Join-Path $DistDir "$StageName.zip"

  if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
  if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
  New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

  Copy-Item (Join-Path $TargetBase "release\netchronos.exe") (Join-Path $StageDir "netchronos.exe")
  Copy-Item (Join-Path $Root "LICENSE-MIT") $StageDir
  Copy-Item (Join-Path $Root "LICENSE-APACHE") $StageDir
  Copy-Item (Join-Path $Root "README.md") $StageDir
  Copy-Item (Join-Path $Root "CHANGELOG.md") $StageDir

  $hashes = Get-ChildItem $StageDir -File | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$h  $($_.Name)"
  }
  Set-Content -Path (Join-Path $StageDir "SHA256SUMS") -Value $hashes -Encoding ASCII

  Compress-Archive -Path $StageDir -DestinationPath $ZipPath -Force
  $zipHash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
  Set-Content -Path (Join-Path $DistDir "SHA256SUMS.win.txt") -Value "$zipHash  $StageName.zip" -Encoding ASCII

  Get-Item (Join-Path $StageDir "netchronos.exe"), $ZipPath | Select-Object Name, Length
  & (Join-Path $StageDir "netchronos.exe") --version
} finally {
  Pop-Location
}

