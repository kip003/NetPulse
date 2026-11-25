# ==============================================================================
# NetPulse Setup & Native Go Application Installer (Windows)
# ==============================================================================
# Features:
#   1) Component Scanner: Checks for existing versions (Python packages & Go binaries)
#   2) Data Preservation: Prompts to preserve captured output and configurations (default: Yes)
#   3) Clean Version Removal: Purges previous Python and Go versions to avoid stale state
#   4) System Dependencies: Verifies Go compiler, Npcap, and Wireshark
#   5) Native Go Compilation: Builds standalone netpulse.exe
#   6) Global Installation: Installs 'netpulse' and 'np' CLI launchers in User PATH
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

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "     NetPulse Windows Setup & Native Go Application Installer" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host ""

$scriptDir = $PSScriptRoot

if ($Reinstall) { $FreshInstall = $true }
if ($Force) { $NonInteractive = $true }
$action = "setup"
if ($Scan) { $action = "scan" }
elseif ($Purge -or $Uninstall) { $action = "purge" }

# ------------------------------------------------------------------------------
# 1. System Component Scanner (Check for Existing Python & Go Versions)
# ------------------------------------------------------------------------------
Write-Host "[1/6] Scanning System for Existing NetPulse Versions..." -ForegroundColor Cyan

$candidateDirs = @(
    "$env:LOCALAPPDATA\Programs\Python\Python313\Scripts",
    "$env:LOCALAPPDATA\Programs\Python\Python312\Scripts",
    "$env:LOCALAPPDATA\Programs\Python\Python311\Scripts",
    "$env:LOCALAPPDATA\Programs\Python\Python314\Scripts",
    "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\Scripts",
    "$env:APPDATA\Python\Python314\Scripts",
    "$env:APPDATA\Python\Python313\Scripts",
    "$env:USERPROFILE\.local\bin"
)

$pyCmd = Get-Command "python.exe" -ErrorAction SilentlyContinue
if ($pyCmd) {
    $pyDir = Split-Path -Path $pyCmd.Source -Parent
    $candidateDirs += (Join-Path $pyDir "Scripts")
}

$foundPythonWrappers = @()
$foundPythonPackages = @()
$foundGoBinaries = @()

foreach ($dir in $candidateDirs) {
    if (Test-Path $dir) {
        foreach ($name in @("netpulse.cmd", "np.cmd", "netpulse", "np", "netpulse.exe", "np.exe")) {
            $target = Join-Path $dir $name
            if (Test-Path $target) {
                if ($name -like "*.exe") {
                    $foundGoBinaries += $target
                } else {
                    $content = Get-Content -Path $target -Raw -ErrorAction SilentlyContinue
                    if ($content -match "python|netpulse_cli\.py") {
                        $foundPythonWrappers += $target
                    } elseif ($content -match "netpulse\.exe") {
                        $foundGoBinaries += $target
                    }
                }
            }
        }
    }
}

if ($pyCmd) {
    try {
        $pipList = & $pyCmd.Source -m pip list 2>$null
        foreach ($p in @("netpulse", "netpulse-ssh")) {
            if ($pipList -match "(?m)^$p\s+") {
                $foundPythonPackages += $p
            }
        }
    } catch {}
}

$localBinExe = Join-Path $scriptDir "bin\netpulse.exe"
if (Test-Path $localBinExe) {
    $foundGoBinaries += "$localBinExe [Workspace Build]"
}

Write-Host "`nSystem Scan Report:" -ForegroundColor Cyan
Write-Host "------------------------------------------------------------------" -ForegroundColor Gray
if (($foundPythonWrappers.Count -gt 0) -or ($foundPythonPackages.Count -gt 0)) {
    Write-Host "  [!] Detected Existing Legacy Python Version:" -ForegroundColor Yellow
    foreach ($p in $foundPythonPackages) {
        Write-Host "    * Pip Package : $p" -ForegroundColor Yellow
    }
    foreach ($w in $foundPythonWrappers) {
        Write-Host "    * Wrapper     : $w" -ForegroundColor Yellow
    }
} else {
    Write-Host "  [+] No legacy Python packages or wrappers detected." -ForegroundColor Green
}

Write-Host ""
if ($foundGoBinaries.Count -gt 0) {
    Write-Host "  [+] Detected Existing Go Version(s):" -ForegroundColor Green
    foreach ($gb in $foundGoBinaries) {
        Write-Host "    * Binary      : $gb" -ForegroundColor Green
    }
} else {
    Write-Host "  * No active Go NetPulse binaries found in system PATH." -ForegroundColor Yellow
}
Write-Host "------------------------------------------------------------------`n" -ForegroundColor Gray

if ($action -eq "scan") {
    Write-Host "Scan complete." -ForegroundColor Green
    exit 0
}

# ------------------------------------------------------------------------------
# 2. Prompt to Preserve Output & Saved Configurations (Default: Yes)
# ------------------------------------------------------------------------------
$sessionLogsDir = Join-Path $env:USERPROFILE "NetPulse_Session_Logs"
$reportsDir = Join-Path $scriptDir "reports"
$configUserDir = Join-Path $env:USERPROFILE ".netpulse-ssh"
$configInventory = Join-Path $scriptDir "inventory.yaml"
$configDevices = Join-Path $scriptDir "devices.yaml"

$hasOutput = (Test-Path $sessionLogsDir) -or (Test-Path $reportsDir)
$hasConfig = (Test-Path $configUserDir) -or (Test-Path $configInventory) -or (Test-Path $configDevices)

if ($hasOutput -or $hasConfig) {
    Write-Host "[2/6] Existing NetPulse Data & Configuration Management:" -ForegroundColor Cyan
    if (Test-Path $sessionLogsDir) { Write-Host "  * Session Logs Directory : $sessionLogsDir" -ForegroundColor Gray }
    if (Test-Path $reportsDir) { Write-Host "  * Generated Reports      : $reportsDir" -ForegroundColor Gray }
    if (Test-Path $configUserDir) { Write-Host "  * User SSH Configuration : $configUserDir" -ForegroundColor Gray }
    if (Test-Path $configInventory) { Write-Host "  * Network Inventory File : $configInventory" -ForegroundColor Gray }
    Write-Host ""

    # Prompt 1: Output and Session Logs (Default: Yes)
    if ($hasOutput) {
        $preserveLogs = "Y"
        if (-not $NonInteractive) {
            $preserveLogs = Read-Host "Preserve captured session output & reports ($sessionLogsDir)? [Y/n, default Y]"
            if (-not $preserveLogs) { $preserveLogs = "Y" }
        }
        if ($preserveLogs -match "^[Nn]") {
            if (Test-Path $sessionLogsDir) { Remove-Item -Path $sessionLogsDir -Recurse -Force -ErrorAction SilentlyContinue }
            if (Test-Path $reportsDir) { Remove-Item -Path "$reportsDir\*" -Recurse -Force -ErrorAction SilentlyContinue }
            Write-Host "  + Purged existing session logs and reports." -ForegroundColor Yellow
        } else {
            Write-Host "  [+] Preserved existing session logs and reports." -ForegroundColor Green
        }
    }

    # Prompt 2: Saved Configurations & Inventory (Default: Yes)
    if ($hasConfig) {
        $preserveCfg = "Y"
        if (-not $NonInteractive) {
            $preserveCfg = Read-Host "Preserve SSH session configuration & inventory data ($configUserDir)? [Y/n, default Y]"
            if (-not $preserveCfg) { $preserveCfg = "Y" }
        }
        if ($preserveCfg -match "^[Nn]") {
            if (Test-Path $configUserDir) { Remove-Item -Path $configUserDir -Recurse -Force -ErrorAction SilentlyContinue }
            if (Test-Path $configInventory) { Remove-Item -Path $configInventory -Force -ErrorAction SilentlyContinue }
            if (Test-Path $configDevices) { Remove-Item -Path $configDevices -Force -ErrorAction SilentlyContinue }
            Write-Host "  + Purged existing SSH configuration and inventory data." -ForegroundColor Yellow
        } else {
            Write-Host "  [+] Preserved existing SSH configuration and inventory data." -ForegroundColor Green
        }
    }
    Write-Host ""
} else {
    Write-Host "[2/6] Data Management: Clean state (no existing logs or config found)." -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# 3. Remove Existing Versions (Python Packages, Wrappers & Old Go Binaries)
# ------------------------------------------------------------------------------
Write-Host "[3/6] Removing Existing Versions (Python & Go)..." -ForegroundColor Cyan

# 3A. Clean Legacy Python Components
if ($pyCmd -and ($foundPythonPackages.Count -gt 0)) {
    foreach ($pkg in $foundPythonPackages) {
        Write-Host "  * Uninstalling legacy pip package: $pkg..." -ForegroundColor Gray
        & $pyCmd.Source -m pip uninstall -y $pkg --quiet 2>$null
        Write-Host "  [+] Removed legacy pip package: $pkg" -ForegroundColor Green
    }
}

foreach ($w in $foundPythonWrappers) {
    Remove-Item -Path $w -Force -ErrorAction SilentlyContinue
    Write-Host "  [+] Removed legacy Python wrapper: $w" -ForegroundColor Green
}

Get-ChildItem -Path $scriptDir -Filter "__pycache__" -Recurse -Directory -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem -Path $scriptDir -Filter "*.pyc" -Recurse -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
Get-ChildItem -Path $scriptDir -Filter "*.egg-info" -Recurse -Directory -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

# 3B. Clean Old Go Binaries & Wrappers in Candidate Paths
$userLocalBin = Join-Path $env:USERPROFILE ".local\bin"
foreach ($binName in @("netpulse.exe", "np.exe")) {
    $targetPath = Join-Path $userLocalBin $binName
    if (Test-Path $targetPath) {
        Remove-Item -Path $targetPath -Force -ErrorAction SilentlyContinue
        Write-Host "  [+] Cleaned existing binary: $targetPath" -ForegroundColor Green
    }
}

foreach ($dir in $candidateDirs) {
    if (Test-Path $dir) {
        foreach ($cmdName in @("netpulse.cmd", "np.cmd")) {
            $wrapperPath = Join-Path $dir $cmdName
            if (Test-Path $wrapperPath) {
                $content = Get-Content -Path $wrapperPath -Raw -ErrorAction SilentlyContinue
                if ($content -match "netpulse\.exe") {
                    Remove-Item -Path $wrapperPath -Force -ErrorAction SilentlyContinue
                    Write-Host "  [+] Cleaned Go command wrapper: $wrapperPath" -ForegroundColor Green
                }
            }
        }
    }
}

$repoBinExe = Join-Path (Join-Path $scriptDir "bin") "netpulse.exe"
if (($action -eq "purge") -and (Test-Path $repoBinExe)) {
    Remove-Item -Path $repoBinExe -Force -ErrorAction SilentlyContinue
    Write-Host "  [+] Cleaned built Go binary: $repoBinExe" -ForegroundColor Green
}

if ($action -eq "purge") {
    Write-Host "`n========================================================================" -ForegroundColor Green
    Write-Host "NetPulse has been completely uninstalled and purged from this system." -ForegroundColor Green
    Write-Host "========================================================================`n" -ForegroundColor Green
    exit 0
}

# ------------------------------------------------------------------------------
# 4. Check and Install Go Compiler
# ------------------------------------------------------------------------------
Write-Host "`n[4/6] Verifying Go Compiler on Windows..." -ForegroundColor Cyan

$goCmd = Get-Command "go.exe" -ErrorAction SilentlyContinue
if (-not $goCmd) {
    $winget = Get-Command "winget.exe" -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Host "  * Go compiler not found. Installing Go via winget..." -ForegroundColor Yellow
        & winget install --id GoLang.Go --silent --accept-package-agreements --accept-source-agreements
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
        $goCmd = Get-Command "go.exe" -ErrorAction SilentlyContinue
    }
}

if ($goCmd) {
    $goVer = & $goCmd.Source version
    Write-Host "  [+] Go compiler verified: $goVer" -ForegroundColor Green
} else {
    Write-Host "  ! Error: Go compiler ('go') is required to build NetPulse Native." -ForegroundColor Red
    Write-Host "    Please install Go from https://go.dev/dl/ and restart PowerShell." -ForegroundColor Yellow
    exit 1
}

# ------------------------------------------------------------------------------
# 5. Build Native Go Binary
# ------------------------------------------------------------------------------
Write-Host "`n[5/6] Building Native Go Application (netpulse.exe)..." -ForegroundColor Cyan

$binDir = Join-Path $scriptDir "bin"
if (-not (Test-Path $binDir)) {
    New-Item -ItemType Directory -Path $binDir -Force | Out-Null
}

$outputExe = Join-Path $binDir "netpulse.exe"
$npVersion = "1.1.1"
$verFile = Join-Path $scriptDir "VERSION"
if (Test-Path $verFile) {
    $fileVer = (Get-Content -Path $verFile -Raw -ErrorAction SilentlyContinue)
    if ($fileVer -and $fileVer.Trim()) { $npVersion = $fileVer.Trim() }
}
$npCommit = "dev"
$npBuildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$gitCmd = Get-Command "git.exe" -ErrorAction SilentlyContinue
if ($gitCmd) {
    $gitVer = & git -C $scriptDir describe --tags --exact-match 2>$null
    if ($gitVer) { $npVersion = ($gitVer | Out-String).Trim() }
    $gitRev = & git -C $scriptDir rev-parse --short HEAD 2>$null
    if ($gitRev) { $npCommit = ($gitRev | Out-String).Trim() }
}
$ldflags = "-s -w -X main.Version=$npVersion -X main.Commit=$npCommit -X main.BuildDate=$npBuildDate"
Write-Host "  * Compiling cmd\netpulse -> bin\netpulse.exe ($npVersion | built=$npBuildDate)..." -ForegroundColor Gray
Push-Location $scriptDir
try {
    & go build -buildvcs=false -ldflags "$ldflags" -o "$outputExe" .\cmd\netpulse
} finally {
    Pop-Location
}

if (Test-Path $outputExe) {
    $size = (Get-Item $outputExe).Length / 1MB
    Write-Host ("  [+] Built standalone Go binary: {0} ({1:N2} MB)" -f $outputExe, $size) -ForegroundColor Green
} else {
    Write-Host "  ! Error: Go compilation failed. 'netpulse.exe' not generated." -ForegroundColor Red
    exit 1
}

# Check Wireshark / Npcap drivers
$winget = Get-Command "winget.exe" -ErrorAction SilentlyContinue
$dumpcapPath = "C:\Program Files\Wireshark\dumpcap.exe"
$hasDumpcap = Test-Path $dumpcapPath
$npcapService = Get-Service npcap -ErrorAction SilentlyContinue

if (-not $SkipWireshark -and $winget) {
    if (-not $hasDumpcap) {
        Write-Host "  * Installing Wireshark via winget..." -ForegroundColor Yellow
        & winget install --id WiresharkFoundation.Wireshark --silent --accept-package-agreements --accept-source-agreements
    }
    if (-not $npcapService) {
        Write-Host "  * Installing Npcap driver via winget..." -ForegroundColor Yellow
        & winget install --id Insecure.Npcap --silent --accept-package-agreements --accept-source-agreements
    }
}

# ------------------------------------------------------------------------------
# 6. Global Command Shortcuts (netpulse & np)
# ------------------------------------------------------------------------------
Write-Host "`n[6/6] Registering Global 'netpulse' and 'np' CLI Commands..." -ForegroundColor Cyan

if (-not (Test-Path $userLocalBin)) {
    New-Item -ItemType Directory -Path $userLocalBin -Force | Out-Null
}

Copy-Item -Path $outputExe -Destination (Join-Path $userLocalBin "netpulse.exe") -Force
Copy-Item -Path $outputExe -Destination (Join-Path $userLocalBin "np.exe") -Force
Write-Host "  [+] Installed native Go binaries to: $userLocalBin\netpulse.exe and np.exe" -ForegroundColor Green

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$userLocalBin*") {
    $newPath = "$userLocalBin;$userPath"
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    $env:Path = "$userLocalBin;$env:Path"
    Write-Host "  [+] Added $userLocalBin to User PATH." -ForegroundColor Green
}

foreach ($dir in $candidateDirs) {
    if ((Test-Path $dir) -and ($env:Path -like "*$dir*")) {
        $cmdPath = Join-Path $dir "netpulse.cmd"
        $npCmdPath = Join-Path $dir "np.cmd"
        Set-Content -Path $cmdPath -Value "@echo off`r`n`"$outputExe`" %*" -Force
        Set-Content -Path $npCmdPath -Value "@echo off`r`n`"$outputExe`" %*" -Force
        Write-Host "  [+] Created command wrappers in $dir" -ForegroundColor Green
        break
    }
}

Write-Host "`n========================================================================" -ForegroundColor Green
Write-Host "  [OK] NetPulse Native Go Setup & Installation Complete!" -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Commands you can run immediately in PowerShell or CMD:"
Write-Host "  np --version                   # Check installed Go version" -ForegroundColor Yellow
Write-Host "  np                             # Open interactive console menu" -ForegroundColor Yellow
Write-Host "  np ssh                         # Open NetPulse SSH Fleet Session Manager" -ForegroundColor Yellow
Write-Host "  np 1.1.1.1                     # Run quick MTR diagnostic trace" -ForegroundColor Yellow
Write-Host "  np subnet 192.168.1.0/24       # Run local subnet scan" -ForegroundColor Yellow
Write-Host "  np audit 1.1.1.1               # Run 5-Phase Full Site Audit" -ForegroundColor Yellow
Write-Host ""
