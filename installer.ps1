[CmdletBinding()]
param([switch]$InstallOptionalAnalysisDependencies)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $ProjectRoot

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.11 or later is required."
}
python -c "import sys; assert sys.version_info >= (3,11), 'Python 3.11+ required'"
if ($LASTEXITCODE -ne 0) { throw "Unsupported Python version." }

if ($InstallOptionalAnalysisDependencies) {
    python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
}

python main.py --check
if ($LASTEXITCODE -ne 0) { throw "Startup validation failed." }
Write-Host "EDR-AI validation complete. Start with: python main.py"
