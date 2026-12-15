<#
start-run.ps1 - one entry point for a data run inside the Windows Sandbox.

Each stage is its own script, so you can run any part on its own:
  benign     kestrelcare\kestrelcare.ps1   KestrelCare IT agent: A1 Defender exclusion, A2 scheduled task,
                                           A4 encoded config push now; A3 inventory as SYSTEM every 30 min
  malicious  atomics\run-atomics.ps1       4 attacker twins of A1-A4, 12 min after start, 7 min apart

Background noise needs no script: Windows itself plus the 30-minute KestrelCare task produce it.

Run from an ELEVATED PowerShell inside the sandbox:
  powershell -ExecutionPolicy Bypass -File C:\lab\start-run.ps1                 # benign, then malicious
  powershell -ExecutionPolicy Bypass -File C:\lab\start-run.ps1 -Stage benign
  powershell -ExecutionPolicy Bypass -File C:\lab\start-run.ps1 -Stage malicious
#>
param(
    [ValidateSet('all', 'benign', 'malicious')][string]$Stage = 'all'
)

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) { Write-Host "Run this from an elevated (Administrator) PowerShell."; return }

$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
function Start-Stage([string]$Name, [string]$Script) {
    Write-Host ("[{0}] starting {1}" -f (Get-Date -Format 'HH:mm:ss'), $Name)
    & $ps -NoProfile -ExecutionPolicy Bypass -File $Script
    Write-Host ("[{0}] finished {1}" -f (Get-Date -Format 'HH:mm:ss'), $Name)
}

if ($Stage -in 'all', 'benign')    { Start-Stage 'benign (KestrelCare)' 'C:\lab\kestrelcare\kestrelcare.ps1' }
if ($Stage -in 'all', 'malicious') { Start-Stage 'malicious twins (about 33 min)' 'C:\lab\atomics\run-atomics.ps1' }
Write-Host "Run complete. Leave the sandbox open ~30 more min so KestrelCare's next SYSTEM inventory also fires."
