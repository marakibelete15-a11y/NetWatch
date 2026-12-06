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
    [ValidateSet("permanent", "timed")]
    [string]$BlockType = "permanent",

    [Parameter(Mandatory = $false)]
    [string]$RuleId = "manual"
)

if (-not $env:OS -or $env:OS -ne "Windows_NT") {
    Write-Error "Refusing: this script requires Windows."
    exit 1
}

$ErrorActionPreference = "Stop"
$ProgramVersion = if ($PSVersionTable.PSVersion) { $PSVersionTable.PSVersion.ToString() } else { "unknown" }

# Paths
$LogFile = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$FallbackLog = "C:\ProgramData\NetWatch\active-responses.log"
$StateFile = "C:\ProgramData\NetWatch\blocked-ips.json"
$AllowlistFile = "C:\ProgramData\NetWatch\allowlist.txt"
$LocalAllowlist = Join-Path $PSScriptRoot "allowlist.example"
$ConfigFile = "C:\ProgramData\NetWatch\netwatch.conf"
$ManagerIP = "10.54.175.191"
if (Test-Path $ConfigFile) {
    foreach ($line in Get-Content $ConfigFile -Encoding UTF8) {
        $clean = $line.Trim()
        if ($clean -match '^NETWATCH_MANAGER_IP=(.+)$') { $ManagerIP = $Matches[1].Trim() }
    }
}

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
    param ([AllowNull()][string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    $parsedIP = $null
    return [System.Net.IPAddress]::TryParse($Candidate.Trim(), [ref]$parsedIP)
}

function Test-IsPrivateOrProtectedAddress {
    param ([string]$IP)
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($IP, [ref]$parsed)) { return $true }
    if ($IP -eq "127.0.0.1" -or $IP -eq "::1" -or $IP -eq "0.0.0.0" -or $IP -eq "::") { return $true }
    if ($IP -eq $ManagerIP) { return $true }
    if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $bytes = $parsed.GetAddressBytes()
        if ($bytes[0] -eq 127 -or $bytes[0] -eq 169 -and $bytes[1] -eq 254 -or $bytes[0] -eq 224) { return $true }
    }
    return $false
}

function Test-CidrOrAddressMatch {
    param ([System.Net.IPAddress]$Address, [string]$Entry)
    $clean = $Entry.Trim()
    if ($clean.Contains("#")) { $clean = $clean.Split("#")[0].Trim() }
    if (-not $clean) { return $false }

    if (-not $clean.Contains("/")) {
        $allowed = $null
        return ([System.Net.IPAddress]::TryParse($clean, [ref]$allowed) -and $allowed.Equals($Address))
    }

    $parts = $clean.Split("/")
    if ($parts.Count -ne 2) { return $false }
    $prefixAddress = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$prefixAddress)) { return $false }
    $prefixLength = 0
    if (-not [int]::TryParse($parts[1], [ref]$prefixLength)) { return $false }

    if ($prefixAddress.AddressFamily -ne $Address.AddressFamily) { return $false }
    $maxPrefix = if ($Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 32 } else { 128 }
    if ($prefixLength -lt 0 -or $prefixLength -gt $maxPrefix) { return $false }

    $networkBytes = $prefixAddress.GetAddressBytes()
    $addressBytes = $Address.GetAddressBytes()
    $fullBytes = [math]::Floor($prefixLength / 8)
    $remainingBits = $prefixLength % 8
    for ($i = 0; $i -lt $fullBytes; $i++) {
        if ($networkBytes[$i] -ne $addressBytes[$i]) { return $false }
    }
    if ($remainingBits -gt 0) {
        $mask = 256 - [math]::Pow(2, 8 - $remainingBits)
        if (($networkBytes[$fullBytes] -band $mask) -ne ($addressBytes[$fullBytes] -band $mask)) { return $false }
    }
    return $true
}

function Test-IsAllowlisted {
    param ([string]$IP)
    if (Test-IsPrivateOrProtectedAddress -IP $IP) { return $true }

    $address = $null
    if (-not [System.Net.IPAddress]::TryParse($IP.Trim(), [ref]$address)) { return $true }

    $targetAllow = if (Test-Path $AllowlistFile) { $AllowlistFile } elseif (Test-Path $LocalAllowlist) { $LocalAllowlist } else { $null }
    if (-not $targetAllow) { return $false }

    foreach ($line in Get-Content $targetAllow -Encoding UTF8) {
        if (Test-CidrOrAddressMatch -Address $address -Entry $line) { return $true }
    }
    return $false
}

function Read-StateFile {
    if (-not (Test-Path $StateFile)) { return @{} }
    try {
        $raw = Get-Content $StateFile -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return @{} }
        $obj = $raw | ConvertFrom-Json -AsHashtable
        if ($obj -is [System.Collections.IDictionary]) { return $obj }
    } catch {
        Write-ResponseLog -ActionName "error" -IP "UNKNOWN" -Type "state" -Rule "none" -Status "STATE_FILE_CORRUPT"
        return $null
    }
    return @{}
}

function Save-StateFile {
    param ([System.Collections.IDictionary]$State)
    $tmp = "$StateFile.tmp"
    try {
        $json = $State | ConvertTo-Json -Depth 4
        Set-Content -Path $tmp -Value $json -Encoding UTF8 -Force
        Move-Item -Path $tmp -Destination $StateFile -Force
        return $true
    } catch {
        if (Test-Path $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
        return $false
    }
}

function Get-NetWatchFirewallRules {
    param ([string]$IP)
    try {
        return Get-NetFirewallRule -ErrorAction Stop | Where-Object {
            $_.Name -like "NetWatch-Block-*-$IP" -or $_.Name -eq "NetWatch-Block-In-$IP" -or $_.Name -eq "NetWatch-Block-Out-$IP"
        }
    } catch {
        return $null
    }
}

function Add-FirewallBlock {
    param ([string]$IP, [string]$Type, [string]$Rule)
    if (-not (Test-ValidIP -Candidate $IP)) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "REJECTED_INVALID_SYNTAX"
        return $false
    }
    if (Test-IsAllowlisted -IP $IP) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "REFUSED_ALLOWLISTED"
        return $true
    }
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "FAILED_NOT_ADMINISTRATOR"
        return $false
    }
    if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "FAILED_FIREWALL_UNAVAILABLE"
        return $false
    }

    $RuleInName = "NetWatch-Block-In-$IP"
    $RuleOutName = "NetWatch-Block-Out-$IP"
    try {
        Remove-NetFirewallRule -Name $RuleInName -ErrorAction SilentlyContinue
        Remove-NetFirewallRule -Name $RuleOutName -ErrorAction SilentlyContinue
        New-NetFirewallRule -Name $RuleInName -DisplayName "NetWatch Inbound Block - $IP" -Direction Inbound -Action Block -RemoteAddress $IP -Enabled True -ErrorAction Stop | Out-Null
        if ($Type -eq "permanent") {
            New-NetFirewallRule -Name $RuleOutName -DisplayName "NetWatch Outbound Block - $IP" -Direction Outbound -Action Block -RemoteAddress $IP -Enabled True -ErrorAction Stop | Out-Null
        }
    } catch {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "FAILED_FIREWALL_RULE"
        return $false
    }

    $createdIn = Get-NetFirewallRule -Name $RuleInName -ErrorAction SilentlyContinue
    if (-not $createdIn -or ($Type -eq "permanent" -and -not (Get-NetFirewallRule -Name $RuleOutName -ErrorAction SilentlyContinue))) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "FAILED_FIREWALL_VERIFY"
        return $false
    }

    $state = Read-StateFile
    if ($null -eq $state) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "FAILED_STATE_CORRUPT"
        return $false
    }
    $expires = $null
    if ($Type -eq "timed") { $expires = (Get-Date).ToUniversalTime().AddMinutes(3).ToString("yyyy-MM-ddTHH:mm:ssZ") }
    $state[$IP] = @{ ip=$IP; block_type=$Type; rule_id=$Rule; timestamp=(Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); expires_at=$expires; status="blocked" }
    if (-not (Save-StateFile -State $state)) {
        Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "FAILED_STATE_UPDATE"
        return $false
    }

    if ($Type -eq "timed") {
        try {
            $taskName = "NetWatch-Expire-$IP"
            $scriptPath = Join-Path $PSScriptRoot "netwatch-block.ps1"
            $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -Action unblock -IPAddress `"$IP`" -RuleId `"$Rule`""
            $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(3))
            Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Description "NetWatch temporary IP block expiration" -Force -ErrorAction Stop | Out-Null
        } catch {
            Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "FAILED_EXPIRATION_TASK"
            return $false
        }
    }

    Write-ResponseLog -ActionName "add" -IP $IP -Type $Type -Rule $Rule -Status "SUCCESS"
    return $true
}

function Remove-FirewallBlock {
    param ([string]$IP, [string]$Rule="manual")
    if (-not (Test-ValidIP -Candidate $IP)) {
        Write-ResponseLog -ActionName "delete" -IP $IP -Type "unblock" -Rule $Rule -Status "REJECTED_INVALID_SYNTAX"
        return $false
    }

    $RuleInName = "NetWatch-Block-In-$IP"
    $RuleOutName = "NetWatch-Block-Out-$IP"
    try {
        Remove-NetFirewallRule -Name $RuleInName -ErrorAction SilentlyContinue
        Remove-NetFirewallRule -Name $RuleOutName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName "NetWatch-Expire-$IP" -Confirm:$false -ErrorAction SilentlyContinue
    } catch {
        Write-ResponseLog -ActionName "delete" -IP $IP -Type "unblock" -Rule $Rule -Status "FAILED_FIREWALL_REMOVE"
        return $false
    }

    if (Get-NetFirewallRule -Name $RuleInName -ErrorAction SilentlyContinue -or Get-NetFirewallRule -Name $RuleOutName -ErrorAction SilentlyContinue) {
        Write-ResponseLog -ActionName "delete" -IP $IP -Type "unblock" -Rule $Rule -Status "FAILED_FIREWALL_VERIFY"
        return $false
    }

    $state = Read-StateFile
    if ($null -ne $state -and $state.ContainsKey($IP)) {
        $state.Remove($IP)
        if (-not (Save-StateFile -State $state)) {
            Write-ResponseLog -ActionName "delete" -IP $IP -Type "unblock" -Rule $Rule -Status "FAILED_STATE_UPDATE"
            return $false
        }
    }

    Write-ResponseLog -ActionName "delete" -IP $IP -Type "unblock" -Rule $Rule -Status "SUCCESS"
    return $true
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
    $removed = Remove-FirewallBlock -IP $IPAddress -Rule "manual_cli"
    if ($removed) {
        Write-Host "Successfully unblocked $IPAddress"
        exit 0
    }
    Write-Error "Failed to unblock $IPAddress"
    exit 1
} elseif ($Action -eq "test-safe") {
    if (-not $IPAddress) { Write-Error "Usage: -Action test-safe -IPAddress <IP>"; exit 1 }
    Write-Host "Initiating 2-minute safe-test block on $IPAddress..."
    $added = Add-FirewallBlock -IP $IPAddress -Type "timed" -Rule "test-safe"
    if (-not $added) { exit 1 }
    $scriptPath = Join-Path $PSScriptRoot "netwatch-block.ps1"
    try {
        $taskName = "NetWatch-Expire-$IPAddress"
        $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -Action unblock -IPAddress `"$IPAddress`" -RuleId test-safe"
        $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(2))
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Description "NetWatch safe-test block expiration" -Force -ErrorAction Stop | Out-Null
    } catch {
        Write-ResponseLog -ActionName "add" -IP $IPAddress -Type "timed" -Rule "test-safe" -Status "FAILED_EXPIRATION_TASK"
        exit 1
    }
    Write-Host "Safe test block active for 120 seconds. Will lift automatically."
    exit 0
} elseif ($Action -eq "block") {
    if (-not $IPAddress) { Write-Error "Usage: -Action block -IPAddress <IP>"; exit 1 }
    $added = Add-FirewallBlock -IP $IPAddress -Type $BlockType -Rule $RuleId
    if ($added) { exit 0 } else { exit 1 }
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
        exit 1
    }

    # Policy determination
    $blockType = "permanent"
    if ($ruleId -eq "100111") {
        $blockType = "timed"
    }

    if ($cmd -eq "add") {
        $added = Add-FirewallBlock -IP $srcIp -Type $blockType -Rule $ruleId
        if (-not $added) { exit 1 }
    } elseif ($cmd -eq "delete") {
        $removed = Remove-FirewallBlock -IP $srcIp -Rule $ruleId
        if (-not $removed) { exit 1 }
    }
} catch {
    Write-ResponseLog -ActionName "error" -IP "UNKNOWN" -Type "none" -Rule "none" -Status "JSON_PARSE_EXCEPTION"
    exit 1
}

exit 0
