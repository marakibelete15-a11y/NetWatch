<!-- Purpose: Summarize telemetry flow, component boundaries, trust assumptions, and deployment topology for this project. Runs on: Any machine with a Markdown viewer; deployed services run on Linux Wazuh manager and Windows/Ubuntu endpoints. -->
# NetWatch Architecture & System Design

NetWatch is a low-cost, multi-tenant SOC-as-a-Service (SOCaaS) demonstration platform built on the open-source Wazuh SIEM/XDR ecosystem. It centralizes security events, detects threats through automated threat intelligence and behavioral anomaly detection, and responds via host-level firewall enforcement.

```mermaid
graph TD
    subgraph Test_Bed ["University Lab Network (Single Bridged LAN)"]
        Attacker["Kali Test Machine<br/>(Hydra / Nmap)<br/>192.168.1.100"]
        WinEndpoint["Windows Endpoint VM<br/>(Wazuh Agent + Sysmon)<br/>192.168.1.60"]
        UbuEndpoint["Ubuntu Endpoint VM<br/>(Wazuh Agent + Auditd)<br/>192.168.1.50"]
    end

    subgraph Core_Manager ["NetWatch Core Manager VM (Fedora Linux, 192.168.1.10)"]
        WazuhMgr["Wazuh Manager 4.x<br/>(Decoders & Rules)"]
        WazuhIdx["Wazuh Indexer<br/>(Alert Storage)"]
        WazuhDash["Wazuh Dashboard<br/>(Visualizations & Heatmap)"]
        CTIEngine["Python CTI Engine<br/>(Feodo + AbuseIPDB)"]
        WatchlistEngine["Python Watchlist Service<br/>(Tails alerts.json)"]
        CDBLists["Wazuh CDB Lists<br/>- blacklisted-ips<br/>- watchlist-ips"]
    end

    subgraph External_Feeds ["Public Threat Feeds (HTTPS)"]
        Feodo["Feodo Tracker JSON"]
        AbuseIPDB["AbuseIPDB API v2"]
    end

    %% Telemetry Flows
    WinEndpoint -->|Port 1514 (Encrypted Events)| WazuhMgr
    UbuEndpoint -->|Port 1514 (Encrypted Events)| WazuhMgr
    Attacker -.->|Port Scans & Brute Force| WinEndpoint
    Attacker -.->|Port Scans & Brute Force| UbuEndpoint

    %% CTI Flows
    External_Feeds -->|Outbound HTTPS| CTIEngine
    CTIEngine -->|Atomic Write & Compile| CDBLists
    CDBLists -->|Real-time CDB Lookup| WazuhMgr

    %% Watchlist Flows
    WazuhMgr -->|Writes alerts.json| WatchlistEngine
    WatchlistEngine -->|Atomic Write & Compile| CDBLists

    %% Active Response Flows
    WazuhMgr -->|Active Response Instructions| UbuEndpoint
    WazuhMgr -->|Active Response Instructions| WinEndpoint
    UbuEndpoint -->|iptables/nftables Drop| UbuEndpoint
    WinEndpoint -->|Windows Defender Firewall Drop| WinEndpoint

    %% Dashboard Flows
    WazuhMgr --> WazuhIdx
    WazuhIdx --> WazuhDash
```

## 1. Core Architectural Pillars

### A. Centralized Multi-Tenant Telemetry (Hub-and-Spoke)
- Endpoints stream encrypted telemetry to the Manager over TCP port 1514 (FR-1.1, FR-1.2, SR-1).
- Tenants are logically isolated and grouped via Wazuh agent groups (`linux-endpoints`, `windows-endpoints`) allowing per-tenant dashboard filtering (FR-1.5).

### B. Cyber Threat Intelligence (CTI) Ingestion Pipeline
- Independent Python service running on a 6-hour systemd timer (`cti.timer`).
- Pulls indicators from Feodo Tracker (malware C2) and AbuseIPDB (reported scanning/brute-force IPs).
- Enforces strict calendar-year freshness: drops indicators from prior calendar years; keeps undated records as current (FR-2.2).
- Validates syntax via Python `ipaddress`, filters non-routable scopes, and excludes allowlisted infrastructure (FR-2.4, FR-4.9, SR-6).
- Atomically writes to `/var/ossec/etc/lists/blacklisted-ips` and invokes `/var/ossec/bin/wazuh-makelists` (FR-2.5, FR-2.6).
- Guarantees failure isolation: network or parse errors leave pre-existing lists completely untouched (FR-2.7, 7.3).

### C. Behavioral Detection & Offender Watchlist
- Rules 100112 (brute force) and 100121 (port scan) fire when attack thresholds are exceeded within configurable time windows.
- The Python watchlist service incrementally tails `/var/ossec/logs/alerts/alerts.json`, persisting file inode and offset.
- Offender IPs are deduplicated and tracked in persistent state (`/var/lib/netwatch/watchlist.json`) with reasons and timestamps.
- Automatically compiles `/var/ossec/etc/lists/watchlist-ips` for instant SIEM matching.
- Any future event from a watchlisted IP fires Rule 100130 (Level 9), alerting analysts to return activity.

### D. Host-Level Active Response (AR)
- Automated containment executed locally on the reporting endpoint:
  - **Linux**: `netwatch-block.sh` inserts drop rules into a dedicated `NETWATCH-BLOCK` iptables chain.
  - **Windows**: `netwatch-block.ps1` manages Windows Defender Firewall rules.
- **Permanent Blocks**: Bidirectional (inbound and outbound) block for CTI matches (100100), brute force (100112), and port scans (100121).
- **Timed Blocks**: Inbound block for repeated attempts below threshold (100111), automatically reopening after 180 seconds.
- **Fail-Safe Allowlist**: Local and manager allowlists prevent self-inflicted denial of service against management or gateway IPs (FR-4.9, SR-5).

---

## 2. Network Topology & Port Bindings

| Port | Protocol | Purpose | Accessible From |
|---|---|---|---|
| **1514** | TCP | Encrypted agent event transmission | Enrolled endpoints |
| **1515** | TCP | Automated agent enrollment daemon | New endpoints enrolling |
| **55000** | TCP | Wazuh Core REST API | Manager localhost & Admin console |
| **443** | TCP | Wazuh Dashboard (HTTPS) | SOC Analyst web browsers |
| **22** | TCP | SSH Administration | Admin workstations only |

All other inbound ports on the Manager are closed via host firewall (SR-7).
