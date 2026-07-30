$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ReportRoot = Join-Path $ProjectRoot "reports"
New-Item -ItemType Directory -Force -Path $ReportRoot | Out-Null

$software = Get-ItemProperty `
HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*

$software |
Select DisplayName, DisplayVersion |
Export-Csv (Join-Path $ReportRoot "software_inventory.csv") -NoTypeInformation
