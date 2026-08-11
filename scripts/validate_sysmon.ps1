[CmdletBinding()]
param(
    [string]$SysmonDirectory = (Join-Path (Split-Path -Parent $PSScriptRoot) "sysmon")
)

$ErrorActionPreference = "Stop"
$resolvedRoot = (Resolve-Path -LiteralPath $SysmonDirectory).Path
$expectedRoot = (Resolve-Path -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) "sysmon")).Path
if ($resolvedRoot -ne $expectedRoot) {
    throw "Validation is restricted to the repository Sysmon directory."
}

$results = foreach ($name in @("Sysmon.exe", "Sysmon64.exe", "Sysmon64a.exe")) {
    $path = Join-Path $resolvedRoot $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        [pscustomobject]@{ File = $name; State = "Not configured"; Detail = "File missing" }
        continue
    }
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    $subject = if ($null -ne $signature.SignerCertificate) {
        $signature.SignerCertificate.Subject
    } else { "" }
    $microsoftSigner = $subject -match "(^|,\s*)O=Microsoft Corporation(,|$)"
    $verified = $signature.Status -eq [System.Management.Automation.SignatureStatus]::Valid -and $microsoftSigner
    [pscustomobject]@{
        File = $name
        SHA256 = $hash
        SignatureStatus = $signature.Status.ToString()
        Signer = $subject
        MicrosoftSigner = $microsoftSigner
        State = if ($verified) { "Configured and verified" } else { "Degraded" }
        Detail = if ($verified) { "Hash calculated and Microsoft Authenticode signature verified." }
                 else { "Refuse execution: signature or signer verification failed." }
    }
}

$results | ConvertTo-Json -Depth 4
if ($results.State -contains "Degraded") { exit 2 }
