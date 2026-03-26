# AI Windows Security Scanner

AI-powered Windows endpoint security framework combining:

• Sysmon telemetry monitoring  
• MITRE ATT&CK technique mapping  
• Machine learning zero-day malware detection  
• Ransomware behaviour detection  
• Credential theft detection  
• Privilege escalation detection  
• Memory injection detection  
• CVE vulnerability scanning  
• VirusTotal threat intelligence integration  
• Automated remediation engine  
• SOC dashboard reporting  

---

# Project Badges

![Python](https://img.shields.io/badge/python-3.11-blue)
![PowerShell](https://img.shields.io/badge/powershell-supported-blue)
![Platform](https://img.shields.io/badge/platform-windows-lightgrey)
![Security](https://img.shields.io/badge/security-endpoint%20defense-green)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-red)

---

# Architecture Overview

Scheduler → Controller → Detection Modules → Response Engine → Dashboard

---

# Features

## Threat Detection

Zero-day malware detection using Machine Learning  
Behaviour-based ransomware detection  
Credential dumping detection  
Privilege escalation detection  
Memory injection detection  
Persistence detection via Sysmon logs  

---

## Threat Intelligence

MITRE ATT&CK mapping  
VirusTotal hash reputation lookup  
CVE vulnerability identification  

---

## Automated Response

Suspicious process termination  
Auto remediation logic  
Quarantine capability  

---

## Monitoring

Weekly automated scan using Windows Task Scheduler  
Real-time monitoring module  
Sysmon log parsing  

---

## Reporting

SOC dashboard (HTML)  
CSV forensic logs  
Centralized security report  

---

# Project Structure

AI-Windows-Security-Scanner

ml/  
scripts/  
sysmon/  
README.md  
requirements.txt  

---

# Installation

## 1 Install Python dependencies

pip install -r requirements.txt

---

## 2 Install Sysmon

sysmon64.exe -i sysmon_config_soc.xml

---

## 3 Run manually

powershell scripts/main_controller.ps1

---

## 4 Schedule weekly scan

Use Windows Task Scheduler to run:

scripts/main_controller.ps1

---

# Output Reports

reports/

soc_dashboard.html  
central_dashboard.html  
sysmon_logs.csv  
software_inventory.csv  
ransomware_alert.csv  

---

# Technologies Used

PowerShell  
Python  
Sysmon  
MITRE ATT&CK Framework  
Machine Learning (scikit-learn)  
VirusTotal API  

---

# Contribution

Contributions are welcome.

You may contribute by:

Improving detection logic  
Adding MITRE ATT&CK mappings  
Enhancing ML model accuracy  
Improving dashboard visualization  
Adding new threat detection modules  

Steps:

Fork repository  
Create feature branch  
Commit changes  
Submit pull request  

---

# License

This project is intended for educational and research purposes.

You may use and modify the code for:

Learning  
Research  
Security testing labs  
Academic projects  

---

# Author

Rivaldo Kurbah

Cybersecurity enthusiast focused on:

Endpoint security research  
Malware detection techniques  
MITRE ATT&CK threat analysis  
Machine learning zero-day detection  
Windows defensive security engineering  

---

# Connect

GitHub:
https://github.com/cybsec-ops
LinkedIn:
www.linkedin.com/in/rivaldo-kurbah-14ab55228

# Disclaimer

This project is intended for educational use only.

Do not deploy in production environments without proper validation.