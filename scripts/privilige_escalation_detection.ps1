Get-WinEvent `
-LogName Security |
Where {

$_.Id -eq 4672

} |
Export-Csv `
C:\SecurityScanner\reports\privilege_escalation.csv