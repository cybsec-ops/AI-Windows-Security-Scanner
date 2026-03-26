$BASE = "C:\SecurityScanner"
$QUARANTINE = "$BASE\quarantine"

if (!(Test-Path $QUARANTINE))
{

New-Item `
-ItemType Directory `
-Path $QUARANTINE

}

Write-Host "Running remediation..."

##################################################
# suspicious process names
##################################################

$suspiciousProcesses = @(
"mimikatz",
"meterpreter",
"powershell"
)

$running = Get-Process

foreach ($proc in $running)
{

foreach ($bad in $suspiciousProcesses)
{

if ($proc.ProcessName -like "*$bad*")
{

Write-Host "Stopping process:" $proc.ProcessName

Stop-Process `
-Id $proc.Id `
-Force `
-ErrorAction SilentlyContinue

}

}

}

##################################################
# quarantine suspicious files
##################################################

$files = Get-ChildItem `
"C:\Users" `
-Recurse `
-ErrorAction SilentlyContinue |
Where {

$_.Extension -match "locked|encrypted|crypt"

}

foreach ($file in $files)
{

Move-Item `
$file.FullName `
$QUARANTINE `
-Force `
-ErrorAction SilentlyContinue

}

Write-Host "Remediation complete"