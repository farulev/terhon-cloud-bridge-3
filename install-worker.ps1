param([Parameter(Mandatory=$true)][string]$Url)
$ErrorActionPreference='Stop'
$root=Join-Path $env:LOCALAPPDATA 'TerhonCloudBridge3'
New-Item -ItemType Directory -Force $root | Out-Null
$python=(Get-Command python.exe -ErrorAction Stop).Source
$target=Join-Path $root 'agent.py'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'agent.py') -Destination $target -Force
& $python $target enroll --url $Url
if($LASTEXITCODE -ne 0){throw 'Enrollment failed; task not installed'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name
$a=New-ScheduledTaskAction -Execute $python -Argument ('"'+$target+'" run') -WorkingDirectory $root
$t=New-ScheduledTaskTrigger -AtLogOn -User $identity
$p=New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited
$s=New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'Terhon-CloudBridge3-Worker' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName 'Terhon-CloudBridge3-Worker'
Write-Output 'Worker task registered; verify the heartbeat in owner.py.'
