<#
.SYNOPSIS
  Builds LateralTrace.exe (single self-contained Windows x64 executable).

.DESCRIPTION
  Requires the Rust toolchain "stable-x86_64-pc-windows-gnu" (no Visual Studio needed):
    rustup-init.exe -y --default-toolchain stable-x86_64-pc-windows-gnu --profile minimal
  Steps: unit tests (optional) -> release build -> copy to .\release -> verify the exe
  imports only DLLs that ship with every Windows 10/11 installation.

.PARAMETER Test
  Also run the unit tests and the end-to-end scenario check (needs Python 3).
#>
param([switch]$Test)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$target = 'x86_64-pc-windows-gnu'

# Windows PowerShell 5.1 turns a native tool's stderr (cargo progress) into an error record
# under 'Stop' when output is redirected; run native tools with 'Continue' and check exit codes.
function Invoke-Native([string]$exe, [string[]]$argv) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $exe @argv 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $prev }
}

$cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
if (-not $cargo) {
    $c = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (Test-Path $c) { $cargo = $c } else { throw 'cargo not found. Install Rust (stable-x86_64-pc-windows-gnu) first, see README.md.' }
}
$rustup = Join-Path (Split-Path $cargo) 'rustup.exe'
if (Test-Path $rustup) {
    $installed = & $rustup target list --installed 2>$null
    if ($installed -notcontains $target) { Invoke-Native $rustup @('target', 'add', $target); if ($LASTEXITCODE) { throw 'rustup target add failed' } }
}

if ($Test) {
    Write-Host '== unit tests' -ForegroundColor Cyan
    Invoke-Native $cargo @('test', '--release', '--target', $target)
    if ($LASTEXITCODE) { throw 'unit tests failed' }
}

Write-Host '== release build' -ForegroundColor Cyan
Invoke-Native $cargo @('build', '--release', '--target', $target)
if ($LASTEXITCODE) { throw 'build failed' }

$out = Join-Path $root 'release'
New-Item -ItemType Directory -Force $out | Out-Null
$exe = Join-Path $out 'LateralTrace.exe'
Copy-Item (Join-Path $root "target\$target\release\LateralTrace.exe") $exe -Force

# ---- verify DLL imports (PE import + delay-import directories)
function Get-PeImports([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    $nsec = [BitConverter]::ToUInt16($b, $pe + 6)
    $optSize = [BitConverter]::ToUInt16($b, $pe + 20)
    $opt = $pe + 24
    $magic = [BitConverter]::ToUInt16($b, $opt)
    $dd = if ($magic -eq 0x20b) { $opt + 112 } else { $opt + 96 }
    $secs = $opt + $optSize
    function RvaToOff([uint32]$rva) {
        for ($i = 0; $i -lt $nsec; $i++) {
            $s = $secs + 40 * $i
            $va = [BitConverter]::ToUInt32($b, $s + 12); $sz = [BitConverter]::ToUInt32($b, $s + 8); $raw = [BitConverter]::ToUInt32($b, $s + 20)
            if ($rva -ge $va -and $rva -lt $va + [Math]::Max($sz, 1)) { return [int]($rva - $va + $raw) }
        }
        return -1
    }
    function ReadName([int]$off) { $e = $off; while ($b[$e] -ne 0) { $e++ }; [Text.Encoding]::ASCII.GetString($b, $off, $e - $off) }
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($idx in 1, 13) {
        $rva = [BitConverter]::ToUInt32($b, $dd + 8 * $idx)
        if ($rva -eq 0) { continue }
        $off = RvaToOff $rva
        $step = if ($idx -eq 1) { 20 } else { 32 }
        $nameAt = if ($idx -eq 1) { 12 } else { 4 }
        while ($off -ge 0) {
            $n = [BitConverter]::ToUInt32($b, $off + $nameAt)
            if ($n -eq 0) { break }
            $names.Add((ReadName (RvaToOff $n)))
            $off += $step
        }
    }
    $names | Sort-Object -Unique
}
$allowed = @('kernel32.dll', 'user32.dll', 'gdi32.dll', 'comdlg32.dll', 'shell32.dll', 'ole32.dll', 'advapi32.dll', 'ntdll.dll', 'ws2_32.dll',
    'bcrypt.dll', 'bcryptprimitives.dll', 'userenv.dll', 'msvcrt.dll', 'comctl32.dll', 'shlwapi.dll', 'oleaut32.dll', 'secur32.dll', 'crypt32.dll')
$imports = Get-PeImports $exe
$bad = $imports | Where-Object { $allowed -notcontains $_.ToLower() -and $_ -notlike 'api-ms-win-*' }
Write-Host ('== imports: ' + ($imports -join ', '))
if ($bad) { throw "Unexpected DLL dependencies: $($bad -join ', ')" }
$size = (Get-Item $exe).Length
Write-Host ("== OK  {0}  ({1:N1} MB, system DLLs only)" -f $exe, ($size / 1MB)) -ForegroundColor Green

if ($Test) {
    Write-Host '== end-to-end scenario' -ForegroundColor Cyan
    $py = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $py) { Write-Warning 'Python not found: skipping testdata\verify_report.py' }
    else {
        Invoke-Native $py @((Join-Path $root 'testdata\verify_report.py'), '--exe', $exe)
        if ($LASTEXITCODE) { throw 'scenario verification failed' }
    }
}
