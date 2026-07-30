# Installation Guide

Follow these steps to run the AI Windows Security Scanner.

---

# Requirements

Windows 10/11
Python 3.10+
PowerShell 5+
Sysmon

---

# Step 1 Install Python libraries

pip install -r requirements.txt

---

# Step 2 Install Sysmon

Download Sysmon from Microsoft Sysinternals.

Extract files into:

SecurityScanner/sysmon/

Install:

sysmon64.exe -i sysmon_config_soc.xml

---

# Step 3 Run manual scan

powershell scripts/main_controller.ps1

---

# Step 4 Schedule weekly scan

Use Windows Task Scheduler.

Trigger:

Weekly → Thursday → 10:00 AM

Program:

powershell.exe

Arguments:

-ExecutionPolicy Bypass -File scripts/main_controller.ps1

---

# Output Reports

reports/

soc_dashboard.html
central_dashboard.html
sysmon_logs.csv
software_inventory.csv

---

# Optional Real-time Monitoring

powershell scripts/realtime_monitor.ps1

---

# Troubleshooting

If ML model missing:

python ml/create_model.py

If Python module missing:

pip install package_name

---

# Author

Rivaldo Kurbah