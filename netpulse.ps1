<#
.SYNOPSIS
    NetPulse Windows PowerShell Launcher (Native Go Edition)
.DESCRIPTION
    Runs the native Go NetPulse binary. Automatically compiles cmd\netpulse -> bin\netpulse.exe
    if not already built.
.EXAMPLE
    .\netpulse.ps1                    # Launches full interactive menu
    .\netpulse.ps1 --version          # Displays installed version
    .\netpulse.ps1 1.1.1.1            # Launches MTR diagnostics on target
    .\netpulse.ps1 ssh                # Opens NetPulse SSH Fleet Session Manager
    .\netpulse.ps1 subnet 192.168.1.0/24
    .\netpulse.ps1 audit 1.1.1.1
#>

param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Arguments
)

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$scriptDir = $PSScriptRoot
$binExe = Join-Path $scriptDir "bin\netpulse.exe"

# 1. Check if bin\netpulse.exe exists
if (-not (Test-Path $binExe)) {
    # Check for go compiler
    $goCmd = Get-Command "go.exe" -ErrorAction SilentlyContinue
    if ($goCmd) {
        Write-Host "[NetPulse] Compiling Native Go application..." -ForegroundColor Cyan
        $binDir = Join-Path $scriptDir "bin"
        if (-not (Test-Path $binDir)) {
            New-Item -ItemType Directory -Path $binDir -Force | Out-Null
        }
        Push-Location $scriptDir
        try {
            & $goCmd.Source build -o "$binExe" .\cmd\netpulse
        } finally {
            Pop-Location
        }
    } else {
        Write-Error "NetPulse native binary ($binExe) not found and Go compiler ('go') is not in PATH. Please run .\setup_windows.ps1 first."
        exit 1
    }
}

if (Test-Path $binExe) {
    & $binExe @Arguments
    exit $LASTEXITCODE
} else {
    Write-Error "Failed to locate or build NetPulse executable: $binExe"
    exit 1
}
