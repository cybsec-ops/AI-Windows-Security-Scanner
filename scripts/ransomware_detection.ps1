$BASE = Split-Path -Parent $PSScriptRoot
$REPORT = "$BASE\reports\ransomware_alert.csv"

New-Item -ItemType Directory -Force -Path "$BASE\reports" | Out-Null

Write-Host "Scanning for ransomware indicators..."

$suspiciousExtensions = @(
".locked",
".encrypted",
".crypt",
".locky",
".wcry"
)

$results = Get-ChildItem `
"C:\Users" `
-Recurse `
-ErrorAction SilentlyContinue |
Where {

$suspiciousExtensions -contains $_.Extension

} |
Select FullName, Extension, LastWriteTime

if ($results)
{

$results |
Export-Csv `
$REPORT `
-NoTypeInformation

Write-Host "Ransomware file detected!"

}
else
{

Write-Host "No ransomware files found"

}
