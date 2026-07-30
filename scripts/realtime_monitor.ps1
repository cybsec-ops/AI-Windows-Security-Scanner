[CmdletBinding()]
param(
    [ValidateRange(10, 3600)][int]$IntervalSeconds = 60,
    [ValidateRange(1, 1000)][int]$MaxEvents = 200
)

$ErrorActionPreference = "Stop"
Write-Host "Starting bounded Sysmon collection. Stop with Ctrl+C."
while ($true) {
    & (Join-Path $PSScriptRoot "collect_sysmon.ps1") -MaxEvents $MaxEvents
    Start-Sleep -Seconds $IntervalSeconds
}
