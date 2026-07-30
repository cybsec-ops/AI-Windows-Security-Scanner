[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Write-Warning @"
Legacy automatic remediation is disabled for safety. It previously terminated
processes and moved user files without evidence, confirmation, expiry or rollback.
Use the EDR-AI dashboard response workflow, where high-impact actions require
explicit analyst confirmation and create audit records.
"@
exit 0
