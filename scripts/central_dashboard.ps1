$reports = Get-ChildItem `
C:\SecurityScanner\reports\*.csv

$html = "<h1>Central Security Dashboard</h1>"

foreach ($file in $reports)
{

$data = Import-Csv $file

$html += $data |
ConvertTo-Html `
-Fragment `
-PreContent "<h2>$($file.Name)</h2>"

}

$html |
Out-File `
C:\SecurityScanner\reports\central_dashboard.html