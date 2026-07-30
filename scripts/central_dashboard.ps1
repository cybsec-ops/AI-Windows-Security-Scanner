$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ReportRoot = Join-Path $ProjectRoot "reports"
New-Item -ItemType Directory -Force -Path $ReportRoot | Out-Null
$reports = Get-ChildItem -Path (Join-Path $ReportRoot "*.csv") -ErrorAction SilentlyContinue

$html = "<h1>Central Security Dashboard</h1>"

foreach ($file in $reports)
{

$data = Import-Csv $file

$html += $data |
ConvertTo-Html `
-Fragment `
-PreContent "<h2>$($file.Name)</h2>"

}

$html | Out-File (Join-Path $ReportRoot "central_dashboard.html")
