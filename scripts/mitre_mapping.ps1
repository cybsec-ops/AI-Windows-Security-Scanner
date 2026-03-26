$score = 0

if ($technique -eq "T1059") {

$score += 5

}

if ($technique -eq "T1547") {

$score += 8

}

if ($score -gt 10) {

Write-Host "High risk attack chain detected"

powershell `
C:\SecurityScanner\scripts\auto_remediation.ps1

}