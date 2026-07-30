$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ReportRoot = Join-Path $ProjectRoot "reports"
New-Item -ItemType Directory -Force -Path $ReportRoot | Out-Null

Get-WinEvent `
-LogName Security |
Where {

$_.Id -eq 4672

} |
Export-Csv (Join-Path $ReportRoot "privilege_escalation.csv") -NoTypeInformation
