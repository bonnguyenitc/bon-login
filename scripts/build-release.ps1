# Builds dist\BonLogin with the desktop app (BonLogin.exe) and the CLI (bon-login.exe).
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

cargo build --release
if ($LASTEXITCODE) { exit $LASTEXITCODE }

$out = 'dist\BonLogin'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory $out | Out-Null
Copy-Item 'target\release\bon-login.exe' "$out\bon-login.exe"
Copy-Item 'LICENSE', 'README.md' $out

# One binary, two PE subsystems: 3 (console) lets shells wait for the CLI, 2 (GUI) opens no console window.
$bytes = [IO.File]::ReadAllBytes((Resolve-Path 'target\release\bon-login.exe'))
$subsystem = [BitConverter]::ToInt32($bytes, 0x3C) + 0x5C
if ($bytes[$subsystem] -ne 3) { throw "Unexpected PE subsystem $($bytes[$subsystem])" }
$bytes[$subsystem] = 2
[IO.File]::WriteAllBytes((Join-Path (Resolve-Path $out) 'BonLogin.exe'), $bytes)

Compress-Archive "$out\*" 'dist\BonLogin-windows-x64.zip' -Force
Write-Host '==> dist\BonLogin-windows-x64.zip'
