$software = Get-ItemProperty `
HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*

$software |
Select DisplayName, DisplayVersion |
Export-Csv `
C:\SecurityScanner\reports\software_inventory.csv