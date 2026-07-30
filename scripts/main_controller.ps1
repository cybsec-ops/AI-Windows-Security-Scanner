[CmdletBinding()]
param(
    [switch]$Check,
    [switch]$CollectSysmon
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot

if ($CollectSysmon) {
    & (Join-Path $PSScriptRoot "collect_sysmon.ps1")
}

$Arguments = @("main.py")
if ($Check) {
    $Arguments += "--check"
}

& python @Arguments
if ($LASTEXITCODE -ne 0) {
    throw "EDR-AI exited with code $LASTEXITCODE"
}
