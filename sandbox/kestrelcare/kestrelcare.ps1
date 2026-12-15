<#
KestrelCare v1 - IT agent of Kestrel Freight (a FICTIONAL company) for agentic-soc-lab.

Purpose: generate BENIGN activity that matches documented false positives of Elastic
prebuilt rules, and write one ground-truth manifest line per action.

Each action spawns its own process on purpose: detection rules match the command line
of a NEW process, not cmdlets run inside an already running PowerShell.

Target rules (from their "False positive analysis" / false_positives notes):
  A1  Windows Defender Exclusions Added via PowerShell  - admins legitimately configure exclusions
  A2  Local Scheduled Task Creation                     - tasks created when installing software
  A3  Account Discovery Command via SYSTEM Account      - discovery is not malicious in isolation
  A4  Suspicious Windows Powershell Arguments           - admin scripts may use encoded commands

Modes:
  -Mode Install   : run once as the sandbox admin. Sets up, triggers the inventory task,
                    then copies the manifest to C:\runs (mapped to sandbox\runs on the host).
  -Mode Inventory : run by the scheduled task as SYSTEM (A3 only).
#>
param(
    [ValidateSet('Install', 'Inventory')][string]$Mode = 'Install',
    [string]$RunId = ([guid]::NewGuid().ToString())
)

$ErrorActionPreference = 'Continue'
$Root     = 'C:\ProgramData\Kestrel'
$Manifest = Join-Path $Root 'manifest.jsonl'
$RunsDir  = 'C:\runs'
$TaskName = 'Kestrel\KestrelCare Inventory'
$PsExe    = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

function Write-Manifest {
    param([string]$Action, [string]$Technique, [string]$ExpectedRule, [string]$Detail)
    $line = [ordered]@{
        run_id           = $RunId
        ts_utc           = (Get-Date).ToUniversalTime().ToString('o')
        host             = $env:COMPUTERNAME
        actor            = 'kestrelcare'
        identity         = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        action           = $Action
        technique        = $Technique
        expected_rule    = $ExpectedRule
        expected_verdict = 'benign'
        detail           = $Detail
    } | ConvertTo-Json -Compress
    # UTF-8 without BOM, so Python can read every line as JSON
    [System.IO.File]::AppendAllText($Manifest, $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-Child {
    param([string]$FilePath, [string]$Arguments)
    Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -WindowStyle Hidden
}

if ($Mode -eq 'Install') {
    New-Item -ItemType Directory -Path $Root -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $Root 'cache') -Force | Out-Null
    Copy-Item -Path $PSCommandPath -Destination (Join-Path $Root 'kestrelcare.ps1') -Force

    # A1: Defender exclusion for KestrelCare's own cache folder (vendor installers do this)
    $cache = Join-Path $Root 'cache'
    Invoke-Child $PsExe "-NoProfile -Command Add-MpPreference -ExclusionPath '$cache'"
    Write-Manifest 'defender_exclusion' 'T1562.001' 'Windows Defender Exclusions Added via PowerShell' "ExclusionPath $cache"
    Write-Host "[A1] Defender exclusion added"

    # A2: register the inventory task, running as SYSTEM every 30 minutes
    $tr = "$PsExe -NoProfile -ExecutionPolicy Bypass -File $Root\kestrelcare.ps1 -Mode Inventory -RunId $RunId"
    Invoke-Child "$env:SystemRoot\System32\cmd.exe" "/c schtasks.exe /Create /TN `"$TaskName`" /TR `"$tr`" /SC MINUTE /MO 30 /RU SYSTEM /F"
    Write-Manifest 'scheduled_task_create' 'T1053.005' 'Local Scheduled Task Creation' "Task $TaskName as SYSTEM"
    Write-Host "[A2] Scheduled task created"

    # schtasks /Create defaults to "start only on AC power"; on a laptop running on battery
    # the task sits in Queued and never starts. Allow it to run on battery.
    $t = Get-ScheduledTask -TaskPath '\Kestrel\' -TaskName 'KestrelCare Inventory'
    $t.Settings.DisallowStartIfOnBatteries = $false
    $t.Settings.StopIfGoingOnBatteries = $false
    Set-ScheduledTask -InputObject $t | Out-Null
    Write-Host "[A2] Task allowed to run on battery"

    # A4: config push by the logged-on IT technician's helper, as an encoded command via cmd.exe.
    # Short form -enc and a cmd.exe parent: the Elastic rule ignores the long -EncodedCommand from a
    # powershell.exe parent and excludes SYSTEM (except for Sysmon datasets).
    $cmd = "Set-Content -Path '$Root\config.txt' -Value 'site=HYD-01;proxy=proxy.kestrel.example'"
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    Invoke-Child "$env:SystemRoot\System32\cmd.exe" "/c powershell.exe -NoProfile -NonInteractive -enc $b64"
    Write-Manifest 'config_push_encoded' 'T1059.001' 'Suspicious Windows Powershell Arguments' 'cmd.exe /c powershell -enc (Set-Content config.txt)'
    Write-Host "[A4] Encoded config push run as the logged-on user"

    # Run the inventory now instead of waiting 30 minutes
    Invoke-Child "$env:SystemRoot\System32\schtasks.exe" "/Run /TN `"$TaskName`""
    Write-Host "Inventory task started as SYSTEM, waiting up to 120 s for A3..."

    # Wait up to 120 s for the SYSTEM task to write its manifest lines
    $deadline = (Get-Date).AddSeconds(120)
    do {
        Start-Sleep -Seconds 5
        # Done when THIS run's SYSTEM inventory line exists (the manifest keeps earlier runs too)
        $done = (Get-Content $Manifest -ErrorAction SilentlyContinue |
                 Where-Object { $_ -like "*`"run_id`":`"$RunId`"*" -and $_ -like '*"action":"asset_inventory"*' } |
                 Measure-Object).Count -gt 0
    } until ($done -or (Get-Date) -gt $deadline)

    # Copy the ground truth out to the host
    if (Test-Path $RunsDir) {
        $out = Join-Path $RunsDir ("manifest-{0}-{1}.jsonl" -f $env:COMPUTERNAME, $RunId)
        Copy-Item -Path $Manifest -Destination $out -Force
        Write-Host "KestrelCare done. Manifest: $out (inventory finished: $done)"
    } else {
        Write-Host "KestrelCare done, but $RunsDir is missing. Manifest left at $Manifest"
    }
}

if ($Mode -eq 'Inventory') {
    # A3: asset inventory as SYSTEM
    Invoke-Child "$env:SystemRoot\System32\whoami.exe" '/all'
    Invoke-Child "$env:SystemRoot\System32\net.exe" 'localgroup administrators'
    Write-Manifest 'asset_inventory' 'T1033' 'Account Discovery Command via SYSTEM Account' 'whoami /all; net localgroup administrators'
}