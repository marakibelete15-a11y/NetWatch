<# Purpose: Guarded Active Response script for Windows endpoints using Windows Defender Firewall. Runs on: Authorized Windows endpoint invoked by Wazuh. #>
# NetWatch Windows Active Response (FR-4.1 - FR-4.10, SR-5, SR-9)

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false)]
    [ValidateSet("list", "unblock", "block", "test-safe")]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [string]$IPAddress,

    [Parameter(Mandatory = $false)]
    [string]$BlockType = "permanent",

    [Parameter(Mandatory = $false)]
    [string]$RuleId = "manual"
)

$ErrorActionPreference = "SilentlyContinue"

# Paths
$LogFile = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$FallbackLog = "C:\ProgramData\NetWatch\active-responses.log"
$StateFile = "C:\ProgramData\NetWatch\blocked-ips.json"
$AllowlistFile = "C:\ProgramData\NetWatch\allowlist.txt"
$LocalAllowlist = Join-Path $PSScriptRoot "allowlist.example"

# Ensure NetWatch data directory exists
if (-not (Test-Path "C:\ProgramData\NetWatch")) {
    New-Item -ItemType Directory -Path "C:\ProgramData\NetWatch" -Force | Out-Null
}

function Write-ResponseLog {
    param (
        [string]$ActionName,
        [string]$IP,
        [string]$Type,
        [string]$Rule,
        [string]$Status
    )
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $hostname = $env:COMPUTERNAME
    $entry = "$ts [netwatch-block-win] ENDPOINT=$hostname ACTION=$ActionName IP=$IP TYPE=$Type RULE=$Rule STATUS=$Status"
    
    $targetLog = if (Test-Path (Split-Path $LogFile)) { $LogFile } else { $FallbackLog }
    Add-Content -Path $targetLog -Value $entry -Encoding UTF8 -Force
}

function Test-ValidIP {
    param ([string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    $parsedIP = $null
    return [System.Net.IPAddress]::TryParse($Candidate.Trim(), [ref]$parsedIP)
}

function Test-IsAllowlisted {
    param ([string]$IP)
    if ($IP -eq "127.0.0.1" -or $IP -eq "::1") { return $true }
    
    $targetAllow = if (Test-Path $AllowlistFile) { $AllowlistFile } elseif (Test-Path $LocalAllowlist) { $LocalAllowlist } else { $null }
    if (-not $targetAllow) { return $false }

    $lines = Get-Content $targetAllow -Encoding UTF8
    foreach ($line in $lines) {
        $clean = $line.Trim()
        if (-not $clean -or $clean.StartsWith("#")) { continue }
        if ($clean.Contains("#")) { $clean = $clean.Split("#")[0].Trim() }
        if ($clean -eq $IP) { return $true }
        # Simple CIDR /24 prefix check for common lab networks
        if ($clean.EndsWith("/24")) {
            $prefix = $clean.Substring(0, $clean.LastIndexOf('.'))
            if ($IP.StartsWith("$prefix.")) { return $true }
        }
    }
    return $false
}

function Add-FirewallBlock {
    param (
        [string]$IP,
        [string]$Type,
        [string]$Rule
    )
    if (-not (Test-ValidIP -Candidate $IP)) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "REJECTED_INVALID_SYNTAX"
        return
    }

    if (Test-IsAllowlisted -IP $IP) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "REFUSED_ALLOWLISTED"
        return
    }

    $RuleInName = "NetWatch-Block-In-$IP"
    $RuleOutName = "NetWatch-Block-Out-$IP"

    # Inbound block
    Remove-NetFirewallRule -Name $RuleInName -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name $RuleInName -DisplayName "NetWatch Inbound Block - $IP" `
        -Direction Inbound -Action Block -RemoteAddress $IP -Enabled True | Out-Null

    # Outbound block for permanent blocks (Contract & FR-4.2)
    if ($Type -eq "permanent") {
        Remove-NetFirewallRule -Name $RuleOutName -ErrorAction SilentlyContinue
        New-NetFirewallRule -Name $RuleOutName -DisplayName "NetWatch Outbound Block - $IP" `
            -Direction Outbound -Action Block -RemoteAddress $IP -Enabled True | Out-Null
    }

    # Persist state to JSON
    $state = @{}
    if (Test-Path $StateFile) {
        try {
            $content = Get-Content $StateFile -Raw -Encoding UTF8
            $state = $content | ConvertFrom-Json -AsHashtable
        } catch { $state = @{} }
    }
    $state[$IP] = @{
        ip = $IP
        block_type = $Type
        rule_id = $Rule
        timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        status = "blocked"
    }
    $state | ConvertTo-Json -Depth 4 | Set-Content -Path $StateFile -Encoding UTF8 -Force

    Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "SUCCESS"
}

function Remove-FirewallBlock {
    param (
        [string]$IP,
        [string]$Rule = "manual"
    )
    if (-not (Test-ValidIP -Candidate $IP)) { return }

    $RuleInName = "NetWatch-Block-In-$IP"
    $RuleOutName = "NetWatch-Block-Out-$IP"

    Remove-NetFirewallRule -Name $RuleInName -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -Name $RuleOutName -ErrorAction SilentlyContinue

    # Update state file
    if (Test-Path $StateFile) {
        try {
            $content = Get-Content $StateFile -Raw -Encoding UTF8
            $state = $content | ConvertFrom-Json -AsHashtable
            if ($state.ContainsKey($IP)) {
                $state.Remove($IP)
                $state | ConvertTo-Json -Depth 4 | Set-Content -Path $StateFile -Encoding UTF8 -Force
            }
        } catch {}
    }

    Write-ResponseLog -ActionName "delete" -IP $IP -Type "unblock" -Rule $Rule -Status "SUCCESS"
}

function Show-Blocks {
    Write-Host "=== NetWatch Blocked IPs (Windows Defender Firewall) ==="
    if (Test-Path $StateFile) {
        try {
            $state = (Get-Content $StateFile -Raw -Encoding UTF8) | ConvertFrom-Json
            $state.PSObject.Properties | ForEach-Object {
                $val = $_.Value
                Write-Host ("{0,-18} {1,-12} {2,-8} {3,-22}" -f $val.ip, $val.block_type, $val.rule_id, $val.timestamp)
            }
        } catch {
            Get-NetFirewallRule -Name "NetWatch-Block-*" | Select-Object Name, DisplayName, Direction, Action
        }
    } else {
        Get-NetFirewallRule -Name "NetWatch-Block-*" | Select-Object Name, DisplayName, Direction, Action
    }
}

# --- CLI Mode Handling ---
if ($Action -eq "list") {
    Show-Blocks
    exit 0
} elseif ($Action -eq "unblock") {
    if (-not $IPAddress) { Write-Error "Usage: -Action unblock -IPAddress <IP>"; exit 1 }
    Remove-FirewallBlock -IP $IPAddress -Rule "manual_cli"
    Write-Host "Successfully unblocked $IPAddress"
    exit 0
} elseif ($Action -eq "test-safe") {
    if (-not $IPAddress) { Write-Error "Usage: -Action test-safe -IPAddress <IP>"; exit 1 }
    Write-Host "Initiating 2-minute safe-test block on $IPAddress..."
    Add-FirewallBlock -IP $IPAddress -Type "timed" -Rule "test-safe"
    # Schedule job for removal in 120 seconds
    Start-Job -ScriptBlock {
        param($targetIP, $scriptPath)
        Start-Sleep -Seconds 120
        & powershell.exe -ExecutionPolicy Bypass -File $scriptPath -Action unblock -IPAddress $targetIP
    } -ArgumentList $IPAddress, $MyInvocation.MyCommand.Path | Out-Null
    Write-Host "Safe test block active for 120 seconds. Will lift automatically."
    exit 0
} elseif ($Action -eq "block") {
    if (-not $IPAddress) { Write-Error "Usage: -Action block -IPAddress <IP>"; exit 1 }
    Add-FirewallBlock -IP $IPAddress -Type $BlockType -Rule $RuleId
    exit 0
}

# --- Wazuh Active Response JSON Stdin Mode ---
$stdinData = [Console]::In.ReadToEnd()
if ([string]::IsNullOrWhiteSpace($stdinData)) {
    exit 0
}

try {
    $parsed = $stdinData | ConvertFrom-Json
    $cmd = $parsed.command
    $alert = $parsed.parameters.alert
    $ruleId = [string]$alert.rule.id
    
    $srcIp = $null
    if ($alert.data -and $alert.data.srcip) {
        $srcIp = $alert.data.srcip
    } elseif ($alert.srcip) {
        $srcIp = $alert.srcip
    }

    if (-not $srcIp) {
        Write-ResponseLog -ActionName "error" -IP "UNKNOWN" -Type "none" -Rule "none" -Status "PARSE_FAILED_NO_SRCIP"
        exit 0
    }

    # Policy determination
    $blockType = "permanent"
    if ($ruleId -eq "100111") {
        $blockType = "timed"
    }

    if ($cmd -eq "add") {
        Add-FirewallBlock -IP $srcIp -Type $blockType -Rule $ruleId
    } elseif ($cmd -eq "delete") {
        Remove-FirewallBlock -IP $srcIp -Rule $ruleId
    }
} catch {
    Write-ResponseLog -ActionName "error" -IP "UNKNOWN" -Type "none" -Rule "none" -Status "JSON_PARSE_EXCEPTION"
}

exit 0
