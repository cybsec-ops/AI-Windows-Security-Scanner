while ($true) {

Write-Host "Realtime monitoring..."

# monitor suspicious processes
Get-Process |
Where {

$_.CPU -gt 300

} | Export-Csv `
C:\SecurityScanner\reports\realtime_process.csv `
-NoTypeInformation

# check sysmon events
powershell C:\SecurityScanner\scripts\parse_sysmon_logs.ps1

# ransomware check
powershell C:\SecurityScanner\scripts\ransomware_detection.ps1

# auto remediation
powershell C:\SecurityScanner\scripts\auto_remediation.ps1

Start-Sleep 60
}