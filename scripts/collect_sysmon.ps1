[CmdletBinding()]
param(
    [ValidateRange(1, 1000)][int]$MaxEvents = 200,
    [string]$ApiBase = "http://127.0.0.1:8765"
)

$ErrorActionPreference = "Stop"
$logName = "Microsoft-Windows-Sysmon/Operational"
$computer = $env:COMPUTERNAME
if ([string]::IsNullOrWhiteSpace($computer)) { $computer = "local-windows-endpoint" }
$headers = @{}
if (-not [string]::IsNullOrWhiteSpace($env:EDR_API_TOKEN)) {
    $headers.Authorization = "Bearer $($env:EDR_API_TOKEN)"
}

try {
    $events = Get-WinEvent -LogName $logName -MaxEvents $MaxEvents -ErrorAction Stop
} catch {
    Write-Error "Sysmon telemetry is unavailable. Confirm Sysmon is installed and this shell can read its event log."
    exit 2
}

foreach ($record in $events) {
    $category = switch ($record.Id) {
        1 { "process" } 3 { "network" } 7 { "process" } 8 { "process" }
        11 { "file" } 12 { "registry" } 13 { "registry" } 22 { "dns" }
        default { "system" }
    }
    $event = @{
        category = $category
        source = "windows_sysmon"
        endpoint_id = $computer
        hostname = $computer
        timestamp = $record.TimeCreated.ToUniversalTime().ToString("o")
        raw_event_reference = "sysmon:$($record.RecordId)"
        evidence = @{
            sysmon_event_id = $record.Id
            provider = $record.ProviderName
            record_id = $record.RecordId
        }
    } | ConvertTo-Json -Depth 5
    try {
        Invoke-RestMethod -Uri "$ApiBase/api/events" -Method Post -Headers $headers `
            -ContentType "application/json" -Body $event | Out-Null
    } catch {
        Write-Warning "Event $($record.RecordId) was not accepted: $($_.Exception.Message)"
    }
}

Write-Host "Submitted $($events.Count) genuine Sysmon records to $ApiBase"
