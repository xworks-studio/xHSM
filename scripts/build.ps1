$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root 'dist'
$Assets64 = Join-Path $Root 'cli\assets\x64'
$Assets86 = Join-Path $Root 'cli\assets\x86'
New-Item -ItemType Directory -Force -Path $Dist, $Assets64, $Assets86 | Out-Null

# Locate Visual Studio vcvarsall.bat
$vcvars = $null
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path $vswhere) {
    $vsPath = & $vswhere -latest -property installationPath
    if ($vsPath) {
        $cand = Join-Path $vsPath 'VC\Auxiliary\Build\vcvarsall.bat'
        if (Test-Path $cand) { $vcvars = $cand }
    }
}
if (-not $vcvars) {
    $found = Get-ChildItem -Path 'C:\Program Files\Microsoft Visual Studio','C:\Program Files (x86)\Microsoft Visual Studio' -Filter 'vcvarsall.bat' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $vcvars = $found.FullName }
}
if (-not $vcvars) { throw 'Visual Studio vcvarsall.bat not found' }

$ProxyDir = Join-Path $Root 'proxy-dll'
$Src = Join-Path $ProxyDir 'winscard_proxy.cpp'
$Def = Join-Path $ProxyDir 'WinSCard.def'

function Build-ProxyDll([string]$Arch, [string]$OutDir) {
    $OutDll = Join-Path $OutDir 'WinSCard.dll'
    $ObjDir = Join-Path $Root "build_$Arch"
    New-Item -ItemType Directory -Force -Path $ObjDir | Out-Null

    $cmd = "`"$vcvars`" $Arch && cl.exe /nologo /O2 /MT /EHsc /W3 /std:c++17 /LD `"$Src`" /Fo`"$ObjDir\\`" /Fe`"$OutDll`" /link /DEF:`"$Def`" ws2_32.lib /IMPLIB:`"$ObjDir\WinSCard.lib`" /PDB:`"$ObjDir\WinSCard.pdb`""
    cmd.exe /c $cmd
    if ($LASTEXITCODE -ne 0) { throw "MSVC build failed for $Arch" }
    Write-Host "  -> $OutDll" -ForegroundColor Green
}

Write-Host '[1/3] Building embedded x64 WinSCard.dll...' -ForegroundColor Cyan
Build-ProxyDll 'x64' $Assets64

Write-Host '[2/3] Building embedded x86 WinSCard.dll...' -ForegroundColor Cyan
Build-ProxyDll 'x86' $Assets86

Write-Host '[3/3] Building unified single-binary xhsm.exe (Go zero-CGO + go:embed)...' -ForegroundColor Cyan
Push-Location (Join-Path $Root 'cli')
$env:CGO_ENABLED = '0'
$OutExe = Join-Path $Dist 'xhsm.exe'
go build -trimpath -ldflags '-s -w' -o $OutExe .
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { throw 'Go build failed' }

$sizeMB = [Math]::Round((Get-Item $OutExe).Length / 1MB, 2)
Write-Host "  -> $OutExe ($sizeMB MB)" -ForegroundColor Green
Write-Host 'Build completed successfully!' -ForegroundColor Green
