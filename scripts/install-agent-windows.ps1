<# Purpose: Installation script for Wazuh Agent and Sysmon on Windows endpoints. Runs on: Windows endpoint in an administrator PowerShell session. #>
# NetWatch Windows Endpoint Setup (FR-1.2, FR-1.3, FR-1.4, FR-1.5, FR-4.6)

[CmdletBinding()]
param (
    [Parameter(Position = 0, Mandatory = $false, HelpMessage = "Wazuh Manager IP address or hostname.")]
    [string]$ManagerHost,

    [Parameter(Position = 1, Mandatory = $false)]
    [string]$AgentName = $env:COMPUTERNAME,

    [Parameter(Position = 2, Mandatory = $false)]
    [string]$AgentGroup = "windows-endpoints"
)

if ([string]::IsNullOrWhiteSpace($ManagerHost) -or $ManagerHost -eq "-h" -or $ManagerHost -eq "--help" -or $ManagerHost -eq "/?") {
    Write-Host "Error: Missing required argument: ManagerHost (Manager IP or hostname)." -ForegroundColor Red
    Write-Host "Usage: .\install-agent-windows.ps1 -ManagerHost <MANAGER_IP_OR_HOSTNAME> [-AgentName <AGENT_NAME>] [-AgentGroup <AGENT_GROUP>]"
    Write-Host "   or: .\install-agent-windows.ps1 <MANAGER_IP_OR_HOSTNAME> [<AGENT_NAME>] [<AGENT_GROUP>]"
    exit 1
}

# Elevate check
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "[!] This script must be run in an elevated Administrator PowerShell console."
    exit 1
}

Write-Host "=== Installing Wazuh Agent for NetWatch (Windows) ==="
Write-Host "Target Manager: $ManagerHost"
Write-Host "Agent Name:     $AgentName"
Write-Host "Agent Group:    $AgentGroup"

$DownloadDir = "C:\Windows\Temp\NetWatchSetup"
if (-not (Test-Path $DownloadDir)) {
    New-Item -ItemType Directory -Path $DownloadDir -Force | Out-Null
}

# 1. Download official Wazuh Agent MSI installer
$MsiUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.10-1.msi"
$MsiPath = Join-Path $DownloadDir "wazuh-agent.msi"

Write-Host "[*] Downloading official Wazuh Agent MSI installer..."
Invoke-WebRequest -Uri $MsiUrl -OutFile $MsiPath -UseBasicParsing

# 2. Run MSI installation with registration parameters
Write-Host "[*] Executing MSI installation..."
$msiArgs = @(
    "/i", "`"$MsiPath`"",
    "/q",
    "WAZUH_MANAGER=`"$ManagerHost`"",
    "WAZUH_REGISTRATION_SERVER=`"$ManagerHost`"",
    "WAZUH_AGENT_GROUP=`"$AgentGroup`"",
    "WAZUH_AGENT_NAME=`"$AgentName`""
)
Start-Process -FilePath "msiexec.exe" -ArgumentList $msiArgs -Wait

# 3. Deploy NetWatch Active Response Script
$ARDir = "C:\Program Files (x86)\ossec-agent\active-response\bin"
if (-not (Test-Path $ARDir)) {
    New-Item -ItemType Directory -Path $ARDir -Force | Out-Null
}
$NetWatchRoot = Split-Path -Parent $PSScriptRoot
$SourcePS1 = Join-Path $NetWatchRoot "active-response\windows\netwatch-block.ps1"
if (Test-Path $SourcePS1) {
    Copy-Item -Path $SourcePS1 -Destination (Join-Path $ARDir "netwatch-block.ps1") -Force
}

# 4. Deploy NetWatch agent configuration and Sysmon configuration
$AgentConfig = Join-Path $NetWatchRoot "agents\windows\ossec-agent.conf"
if (Test-Path $AgentConfig) {
    $AgentConfigDst = "C:\Program Files (x86)\ossec-agent\ossec.conf"
    if (-not (Test-Path $AgentConfigDst)) { Copy-Item -Path $AgentConfig -Destination $AgentConfigDst -Force }
}
$SysmonConfig = Join-Path $NetWatchRoot "agents\windows\sysmon-config.xml"
if (Test-Path $SysmonConfig) { Copy-Item -Path $SysmonConfig -Destination "C:\Windows\Temp\NetWatchSetup\sysmon-config.xml" -Force }

# 4. Deploy Allowlist
$AllowlistDst = "C:\ProgramData\NetWatch\allowlist.txt"
$NetWatchConf = "C:\ProgramData\NetWatch\netwatch.conf"
Set-Content -Path $NetWatchConf -Value "NETWATCH_MANAGER_IP=$ManagerHost`nNETWATCH_ALLOWLIST_FILE=$AllowlistDst" -Encoding UTF8 -Force
$SourceAllow = Join-Path $NetWatchRoot "manager\lists\allowlist"
if ((-not (Test-Path $AllowlistDst)) -and (Test-Path $SourceAllow)) {
    Copy-Item -Path $SourceAllow -Destination $AllowlistDst -Force
}

# 5. Enable Windows Defender Firewall Dropped Connection Logging (FR-1.3)
$FWLogScript = Join-Path $NetWatchRoot "agents\windows\firewall-logging.ps1"
if (Test-Path $FWLogScript) {
    Write-Host "[*] Configuring Windows Firewall dropped connection logging..."
    & $FWLogScript
}

# 6. Start Wazuh Agent Service
Write-Host "[*] Starting Wazuh Agent service..."
Start-Service -Name "wazuh-agent" -ErrorAction SilentlyContinue

Write-Host "[+] Windows endpoint setup complete and registered to group '$AgentGroup'."
