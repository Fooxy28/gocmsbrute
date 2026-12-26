# Build cmsBrutePass Go (GUI + CLI) ke folder dist\
# Pemakaian: powershell -ExecutionPolicy Bypass -File .\build.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$go = 'C:\Users\Fey\sdk\go\bin\go.exe'
if (-not (Test-Path $go)) { $go = 'go' }
$env:GOPATH = if ($env:GOPATH) { $env:GOPATH } else { 'C:\Users\Fey\go' }

& $go vet ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $go test ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$dist = Join-Path $root 'dist'
if (-not (Test-Path $dist)) { New-Item -ItemType Directory -Path $dist | Out-Null }

& $go build -ldflags '-H=windowsgui -s -w' -o (Join-Path $dist 'cmsBrutePass.exe') ./cmd/cmsbrute
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $go build -ldflags '-s -w' -o (Join-Path $dist 'cmsbrute-cli.exe') ./cmd/cmsbrute
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host 'Build OK: dist\cmsBrutePass.exe, dist\cmsbrute-cli.exe'
