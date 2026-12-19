#Requires -RunAsAdministrator
<#
 Installs the Zentcore agent as a SYSTEM scheduled task that starts at boot and restarts on failure.
 Usage: .\install.ps1 -ServerUrl https://siem.company.local:8443 -EnrollToken <token> [-CaBundle C:\path\ca.pem]
 Deploy to many PCs via Intune / GPO startup script / SCCM using this same command.
#>
param(
  [Parameter(Mandatory)][string]$ServerUrl,
  [Parameter(Mandatory)][string]$EnrollToken,
  [string]$CaBundle = "",
  [string]$Exe = "$PSScriptRoot\zentcore-agent.exe"
)
$ErrorActionPreference = "Stop"
$bin  = "C:\Program Files\ZentcoreAgent"
$data = "C:\ProgramData\ZentcoreAgent"
New-Item -ItemType Directory -Force $bin, $data | Out-Null
Copy-Item $Exe "$bin\zentcore-agent.exe" -Force

@{ server_url=$ServerUrl; enroll_token=$EnrollToken; interval=10; ca_bundle=$CaBundle;
   watch_paths=@("C:\Users"); sensitive_paths=@("c:\finance","c:\hr","c:\shares\confidential") } |
  ConvertTo-Json | Set-Content "$data\config.json" -Encoding UTF8

# Only SYSTEM and Administrators may read/modify agent config, state and binary (tamper resistance).
foreach ($p in $bin, $data) {
  icacls $p /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
}

$action    = New-ScheduledTaskAction -Execute "$bin\zentcore-agent.exe" -Argument "run" -WorkingDirectory $bin
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
             -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "ZentcoreAgent" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "ZentcoreAgent"
Write-Host "Zentcore agent installed and started. Log: $data\agent.log"
