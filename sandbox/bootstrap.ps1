$ErrorActionPreference = 'Continue'
Start-Transcript -Path C:\bootstrap.log

# 1. Copy tools somewhere writable (C:\lab is read-only)
Copy-Item -Path C:\lab\tools -Destination C:\labtools -Recurse -Force

# 2. Audit policy: everything on, except the two noisiest network categories (Sysmon covers network)
auditpol /set /category:* /success:enable /failure:enable
auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:disable
auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:disable /failure:disable

# 3. Include command lines in 4688 process creation events
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $k -Force | Out-Null
New-ItemProperty -Path $k -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null

# 4. PowerShell script block and module logging
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$ps\ScriptBlockLogging" -Force | Out-Null
New-ItemProperty -Path "$ps\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force | Out-Null
New-Item -Path "$ps\ModuleLogging\ModuleNames" -Force | Out-Null
New-ItemProperty -Path "$ps\ModuleLogging" -Name EnableModuleLogging -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path "$ps\ModuleLogging\ModuleNames" -Name '*' -Value '*' -PropertyType String -Force | Out-Null

# 5. Turn on channels that are off by default, and enlarge the Security log to 1 GB
wevtutil sl "Microsoft-Windows-TaskScheduler/Operational" /e:true
wevtutil sl "Microsoft-Windows-PrintService/Operational" /e:true
wevtutil sl Security /ms:1073741824

# 6. Install Sysmon with your config
& C:\labtools\sysmon\Sysmon64.exe -accepteula -i C:\lab\config\sysmonconfig.xml

# 7. Find your laptop (the sandbox's gateway) and check Elasticsearch is reachable
$gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop
$env:ES_HOST = "http://${gw}:9200"
$env:ES_PASSWORD = (Get-Content C:\lab\tools\es_password.txt -Raw).Trim()
Test-NetConnection -ComputerName $gw -Port 9200

# 8. Start Winlogbeat in its own window so you can watch it
$wlb = 'C:\labtools\winlogbeat\winlogbeat-9.5.6-windows-x86_64'
Start-Process -FilePath "$wlb\winlogbeat.exe" -ArgumentList @('-c','C:\lab\config\winlogbeat.yml','-e','--path.home',$wlb,'--path.data','C:\labtools\wlb-data') -WorkingDirectory $wlb

Stop-Transcript