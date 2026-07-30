$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ReportRoot = Join-Path $ProjectRoot "reports"
New-Item -ItemType Directory -Force -Path $ReportRoot | Out-Null

Get-Process |
Where {

$_.ProcessName -match "mimikatz|lazagne"

} |
Export-Csv (Join-Path $ReportRoot "credential_alert.csv") `
-NoTypeInformation
