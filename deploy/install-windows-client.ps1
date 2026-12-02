# Install the headless Lumenfold client on Windows.
# Repository: https://github.com/Black-Moon-Grp/Lumenfold
#   git clone https://github.com/Black-Moon-Grp/Lumenfold.git
#   powershell -ExecutionPolicy Bypass -File Lumenfold\deploy\install-windows-client.ps1
# Script: https://raw.githubusercontent.com/Black-Moon-Grp/Lumenfold/main/deploy/install-windows-client.ps1
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Dest = Join-Path $env:LOCALAPPDATA "Lumenfold"
$Bin = Join-Path $Dest "bin"
New-Item -ItemType Directory -Force -Path $Dest, $Bin, (Join-Path $Dest "server") | Out-Null
Copy-Item -Recurse -Force (Join-Path $Root "cli") $Dest
Copy-Item -Recurse -Force (Join-Path $Root "server\lumenfold") (Join-Path $Dest "server\lumenfold")

$Pins = Get-Content (Join-Path $Root "deploy\pins.json") -Raw | ConvertFrom-Json
$Asset = "Xray-windows-64.zip"
$Expected = $Pins.xray_sha256.$Asset
if (-not $Expected) { throw "No pinned SHA-256 for $Asset" }
$Url = "https://github.com/XTLS/Xray-core/releases/download/$($Pins.xray_version)/$Asset"
$Zip = Join-Path $env:TEMP "lumenfold-xray.zip"
Invoke-WebRequest -Uri $Url -OutFile $Zip
$Actual = (Get-FileHash -Algorithm SHA256 $Zip).Hash.ToLower()
if ($Actual -ne $Expected.ToLower()) { throw "Xray checksum mismatch" }
Expand-Archive -Path $Zip -DestinationPath (Join-Path $Dest "xray-dist") -Force
Copy-Item (Join-Path $Dest "xray-dist\xray.exe") (Join-Path $Bin "xray.exe") -Force

$Wrapper = Join-Path $Bin "lumenfold.cmd"
@"
@echo off
set PYTHONPATH=$Dest\server
set XRAY_BIN=$Bin\xray.exe
python "%Dest%\cli\lumenfold_cli.py" %*
"@ | Set-Content -Encoding ASCII $Wrapper

Write-Host "Installed $Wrapper"
Write-Host "Add $Bin to your user PATH, then:"
Write-Host "  lumenfold login --server http://RELAY:8741 --token lf_..."
Write-Host "The Flutter GUI is built separately. See docs/PLATFORMS.md."
