#########################################################
# MASTER SECURITY PIPELINE CONTROLLER
#########################################################

$BASE = "C:\SecurityScanner"
$SCRIPTS = "$BASE\scripts"
$ML = "$BASE\ml"
$REPORTS = "$BASE\reports"

# ensure folders exist
New-Item -ItemType Directory -Force -Path $REPORTS | Out-Null

Write-Host ""
Write-Host "===== STARTING SECURITY PIPELINE ====="
Write-Host ""

#########################################################
# 1 ML detection
#########################################################

Write-Host "Running ML detection..."

python "$ML\ml_detector.py"

Write-Host "ML step completed"
Write-Host ""

#########################################################
# 2 Sysmon parsing
#########################################################

Write-Host "Parsing Sysmon logs..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\parse_sysmon_logs.ps1"

Write-Host "Sysmon step completed"
Write-Host ""

#########################################################
# 3 MITRE mapping
#########################################################

Write-Host "MITRE mapping..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\mitre_mapping.ps1"

Write-Host "MITRE step completed"
Write-Host ""

#########################################################
# 4 ransomware detection
#########################################################

Write-Host "Checking ransomware..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\ransomware_detection.ps1"

Write-Host "Ransomware step completed"
Write-Host ""

#########################################################
# 5 memory injection
#########################################################

Write-Host "Checking memory injection..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\memory_injection.ps1"

Write-Host "Memory step completed"
Write-Host ""

#########################################################
# 6 credential detection
#########################################################

Write-Host "Checking credential theft..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\credential_detection.ps1"

Write-Host "Credential step completed"
Write-Host ""

#########################################################
# 7 privilege escalation
#########################################################

Write-Host "Checking privilege escalation..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\privilege_escalation_detection.ps1"

Write-Host "Privilege step completed"
Write-Host ""

#########################################################
# 8 CVE scan
#########################################################

Write-Host "Scanning installed software..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\cve_scanner.ps1"

Write-Host "CVE step completed"
Write-Host ""

#########################################################
# 9 VirusTotal
#########################################################

Write-Host "Checking VirusTotal..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\virustotal_check.ps1"

Write-Host "VirusTotal step completed"
Write-Host ""

#########################################################
# 10 remediation
#########################################################

Write-Host "Running remediation..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\auto_remediation.ps1"

Write-Host "Remediation step completed"
Write-Host ""

#########################################################
# 11 dashboard
#########################################################

Write-Host "Generating dashboard..."

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\dashboard.ps1"

powershell -ExecutionPolicy Bypass -File "$SCRIPTS\central_dashboard.ps1"

Write-Host "Dashboard step completed"
Write-Host ""

Write-Host "===== PIPELINE COMPLETE ====="
Write-Host ""