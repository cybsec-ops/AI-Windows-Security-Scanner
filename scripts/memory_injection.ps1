Get-WinEvent `
-LogName "Microsoft-Windows-Sysmon/Operational" |
Where {

$_.Id -eq 8

} |
Export-Csv `
C:\SecurityScanner\reports\memory_injection.csv `
-NoTypeInformation