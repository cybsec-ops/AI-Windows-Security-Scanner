Get-Process |
Where {

$_.ProcessName -match "mimikatz|lazagne"

} |
Export-Csv `
C:\SecurityScanner\reports\credential_alert.csv `
-NoTypeInformation