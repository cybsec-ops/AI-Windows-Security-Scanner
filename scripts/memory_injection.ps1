$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ReportRoot = Join-Path $ProjectRoot "reports"
New-Item -ItemType Directory -Force -Path $ReportRoot | Out-Null

Get-WinEvent `
-LogName "Microsoft-Windows-Sysmon/Operational" |
Where {

$_.Id -eq 8

} |
Export-Csv (Join-Path $ReportRoot "memory_injection.csv") `
-NoTypeInformation
