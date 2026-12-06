# ==============================================================================
# NetPulse Windows Uninstaller Wrapper
# Defaults to -Purge unless an explicit mode switch is provided.
# ==============================================================================

param(
    [switch]$Setup,
    [switch]$Upgrade,
    [switch]$Scan,
    [switch]$FreshInstall,
    [switch]$Reinstall,
    [switch]$Purge,
    [switch]$Uninstall,
    [switch]$SkipWireshark,
    [switch]$NonInteractive,
    [switch]$Force
)

$setupScript = Join-Path $PSScriptRoot "setup_windows.ps1"
if (-not (Test-Path $setupScript)) {
    Write-Host "Error: setup_windows.ps1 not found in $($PSScriptRoot)" -ForegroundColor Red
    exit 1
}

$forwardParams = @{}
foreach ($entry in $PSBoundParameters.GetEnumerator()) {
    $forwardParams[$entry.Key] = $entry.Value
}

if (-not ($Setup -or $Upgrade -or $Scan -or $FreshInstall -or $Reinstall -or $Purge -or $Uninstall)) {
    $forwardParams["Purge"] = $true
}

& $setupScript @forwardParams
exit $LASTEXITCODE
