param([string]$Zip = "C:\Windows\Temp\mmit-smoke.zip")
$ErrorActionPreference = "Continue"
$D = "C:\Windows\Temp\mmitsmoke"; $I = "C:\mmit-smoke"; $TN = "MMIT Smoke"; $P = 18080
"host: $env:COMPUTERNAME"
$ag0 = Get-ScheduledTask -TaskName "MMIT Agent" -ErrorAction SilentlyContinue; "agent task before: $($ag0.State)"
if (Test-Path $I) { "leftover $I : abort"; return }
if (Get-NetTCPConnection -LocalPort $P -State Listen -ErrorAction SilentlyContinue) { "port busy: abort"; return }
Remove-Item $D -Recurse -Force -ErrorAction SilentlyContinue; Expand-Archive $Zip -DestinationPath $D -Force
$t0 = Get-Date
$out = & powershell -NoProfile -ExecutionPolicy Bypass -File "$D\install\server\install-windows.ps1" -AcceptLicense -Port $P -InstallDir $I -TaskName $TN 2>&1
"installer exit $LASTEXITCODE in $([int]((Get-Date)-$t0).TotalSeconds) s"; $out | Select-String -Pattern "MMIT install|Health:|running at|rror" | Select-Object -Last 5 | ForEach-Object { "  $_" }
$pp = Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -like "$I*" }
foreach ($x in $pp) { $o = Invoke-CimMethod -InputObject $x -MethodName GetOwner; "process $($x.ProcessId) owner: $($o.Domain)\$($o.User)" }
$tk = Get-ScheduledTask -TaskName $TN; "task: $($tk.State) principal $($tk.Principal.UserId) runlevel $($tk.Principal.RunLevel)"
"== smoke"
Copy-Item "C:\Windows\Temp\smoke.py" "$I\smoke.py" -Force
& "$I\.venv\Scripts\python.exe" "$I\smoke.py" "http://127.0.0.1:$P" 2>&1; "smoke exit $LASTEXITCODE"
$log = Get-Content "$I\logs\mmit.log" -ErrorAction SilentlyContinue
"log lines: $($log.Count) tracebacks: $(($log | Select-String -Pattern 'Traceback').Count) errors: $(($log | Select-String -Pattern ' ERROR ').Count)"
"== uninstall"
& powershell -NoProfile -ExecutionPolicy Bypass -File "$D\install\server\install-windows.ps1" -Uninstall -InstallDir $I -TaskName $TN -PurgeData 2>&1 | Select-Object -Last 2
"after: dir=$(if (Test-Path $I) {'PRESENT'} else {'gone'}) task=$(if (Get-ScheduledTask -TaskName $TN -ErrorAction SilentlyContinue) {'PRESENT'} else {'gone'}) port=$(@(Get-NetTCPConnection -LocalPort $P -State Listen -ErrorAction SilentlyContinue).Count) data-copies=$(@(Get-Item "$I.data-*" -ErrorAction SilentlyContinue).Count) python-left=$(@(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -like "$I*" }).Count)"
Remove-Item $D, $Zip, "C:\Windows\Temp\smoke.py" -Recurse -Force -ErrorAction SilentlyContinue
$ag1 = Get-ScheduledTask -TaskName "MMIT Agent" -ErrorAction SilentlyContinue; "agent task after: $($ag1.State)"
"== done"
