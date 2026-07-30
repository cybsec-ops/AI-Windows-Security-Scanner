$BASE = Split-Path -Parent $PSScriptRoot
$REPORT = "$BASE\reports\sysmon_logs.csv"

mkdir "$BASE\reports" -ErrorAction SilentlyContinue

Write-Host "Collecting Sysmon logs..."

$events = Get-WinEvent `
-LogName "Microsoft-Windows-Sysmon/Operational" `
-MaxEvents 200 `
-ErrorAction SilentlyContinue

$result = foreach ($event in $events)
{

[PSCustomObject]@{

TimeCreated = $event.TimeCreated
EventID = $event.Id
Message = $event.Message

}

}

$result | Export-Csv $REPORT -NoTypeInformation

Write-Host "Sysmon logs saved"
