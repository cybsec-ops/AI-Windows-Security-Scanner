[CmdletBinding()]
param(
    [switch]$InstallOptionalAnalysisDependencies,
    [switch]$ValidateOnly,
    [string]$DataDirectory = (Join-Path $env:ProgramData "EDR-AI")
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $ProjectRoot
$planned = @(
    "Validate Windows architecture and Python 3.11+",
    "Validate application startup without installing a service",
    "Preserve existing configuration and data under $DataDirectory"
)
Write-Host "Planned actions:"
$planned | ForEach-Object { Write-Host " - $_" }

if (-not [Environment]::Is64BitOperatingSystem) {
    throw "A 64-bit Windows operating system is required."
}

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.11 or later is required."
}
python -c "import sys; assert sys.version_info >= (3,11), 'Python 3.11+ required'"
if ($LASTEXITCODE -ne 0) { throw "Unsupported Python version." }

if ($InstallOptionalAnalysisDependencies -and -not $ValidateOnly) {
    python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
}

python main.py --check
if ($LASTEXITCODE -ne 0) { throw "Startup validation failed." }
Write-Host "EDR-AI validation complete. Start with: python main.py"
if ($ValidateOnly) {
    Write-Host "Validation-only mode made no service or protected-directory changes."
}
