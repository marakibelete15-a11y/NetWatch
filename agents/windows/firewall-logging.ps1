<# Purpose: Enables Windows Defender Firewall dropped packet logging for NetWatch detection. Runs on: Windows endpoint in an administrator PowerShell session. #>
# NetWatch Windows Firewall Logging Configuration (FR-1.3)

[CmdletBinding()]
param ()

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "This script must be executed in an elevated PowerShell session."
    exit 1
}

$LogDir = "$env:SystemRoot\System32\LogFiles\Firewall"
$LogPath = "$LogDir\pfirewall.log"

if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

Write-Host "Configuring Windows Defender Firewall dropped packet logging to $LogPath..."

# Configure Domain, Private, and Public profiles to log dropped connections
Set-NetFirewallProfile -Profile Domain,Private,Public `
    -LogBlocked True `
    -LogIgnored True `
    -LogAllowed False `
    -LogFileName $LogPath `
    -LogMaxSizeKilobytes 16384

Write-Host "Windows Defender Firewall dropped connection logging successfully enabled."
