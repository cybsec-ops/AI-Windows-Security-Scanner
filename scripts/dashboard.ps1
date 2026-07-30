$BASE = Split-Path -Parent $PSScriptRoot
$REPORT = "$BASE\reports"

mkdir $REPORT -ErrorAction SilentlyContinue

$sysmon_file = "$REPORT\sysmon_logs.csv"

if (Test-Path $sysmon_file)
{

$sysmon = Import-Csv $sysmon_file

}
else
{

$sysmon = @()

}

$html = @"

<html>

<body>

<h1>Security Dashboard</h1>

<h2>Sysmon Events</h2>

$(

$sysmon |
Select TimeCreated, EventID |
ConvertTo-Html -Fragment

)

</body>

</html>

"@

$html | Out-File "$REPORT\soc_dashboard.html"

Write-Host "Dashboard created"
