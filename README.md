# NetWatch

NetWatch is a Wazuh-based SOC-as-a-Service university project. It provides centralized security monitoring, custom detection rules and decoders, threat intelligence integration, watchlist tracking, and controlled active response.

## Architecture Overview

Windows and Ubuntu endpoints send security telemetry to the Wazuh Manager. Manager rules and decoders identify events. The CTI Python pipeline retrieves and validates configured feeds and prepares manager CDB list inputs. The Python watchlist component reads alert data and maintains watchlist state. Optional active-response scripts are intended for explicitly authorized lab hosts with allowlist checks.

```text
Windows / Ubuntu agents
          |
          v
    Wazuh Manager
          |
          v
   Detection Rules
          |
          v
      Alerts
          |
          v
   Watchlist Service
          |
          v
 Authorized Response

CTI Pipeline ------> Wazuh CDB Lists
Wazuh Manager -----> Wazuh Indexer -----> Dashboard
```

## Prerequisites

- Fedora Linux host for the Wazuh Manager and Linux services.
- Windows and Ubuntu lab endpoints.
- Compatible Wazuh Manager and agents.
- Python 3 and pip for CTI and watchlist utilities.
- Bash on Linux and PowerShell on Windows.
- A controlled university lab and authorization before enabling response actions.

## Quick Start: Fedora Wazuh Server

Use these steps whenever you start your NetWatch lab.

### 1. Connect to the hotspot

- Turn on your phone hotspot.
- Connect Fedora to the hotspot.
- Check the network interface:

```bash
nmcli device status
```

### 2. Check the current manager IP

```bash
ip -4 addr show wlp0s20f3
```

Look for the `inet` address.

Example:

```text
inet 10.54.175.191/24
```

**Important:**

- The manager IP may change when the hotspot or network changes.
- Use the currently reachable manager IP when configuring Windows and Ubuntu agents.
- Do not assume an old IP address is still correct.
- Check that Fedora and the endpoints can communicate over the same network or an appropriately routed network.

### 3. Check Wazuh services

```bash
for service in wazuh-manager wazuh-indexer wazuh-dashboard filebeat; do
    printf "%-20s" "$service"
    systemctl is-active "$service"
done
```

Expected result: all four services report `active`.

For detailed service information:

```bash
sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard filebeat
```

### 4. Check firewall configuration

```bash
sudo firewall-cmd --list-ports
sudo firewall-cmd --permanent --list-ports
sudo firewall-cmd --list-services
```

Common Wazuh network ports include:

| Port | Protocol | Purpose |
|---|---|---|
| 1514 | TCP | Agent communication |
| 1515 | TCP | Agent enrollment |
| 443 | TCP | Wazuh Dashboard |
| 55000 | TCP | Wazuh API |

Open only the ports required by your actual configuration and network design. Do not unnecessarily expose the Indexer or management interfaces.

### 5. Open the Wazuh Dashboard

On Fedora, open this address in Firefox:

```text
https://127.0.0.1
```

You may encounter a certificate warning if Firefox does not trust the local certificate.

Log in using the credentials configured during Wazuh installation. Never store administrator passwords in this repository.

Check that the dashboard loads and the manager is healthy.

### 6. Check connected agents

```bash
sudo /var/ossec/bin/agent_control -l
```

Initially, you may see only the local manager:

```text
ID: 000, Name: fedora (server), IP: 127.0.0.1, Active/Local
```

After endpoint enrollment, Windows and Ubuntu agents should appear in this list.

## NetWatch Configuration and Deployment

Repository detection rules:

```text
manager/rules/local_rules.xml
```

Repository custom decoders:

```text
manager/decoders/local_decoder.xml
```

The deployed Wazuh files are:

```text
/var/ossec/etc/rules/netwatch_rules.xml
/var/ossec/etc/decoders/netwatch_decoders.xml
```

After changing rules or decoders:

1. Validate the repository files.
2. Back up the existing live files.
3. Deploy the reviewed files.
4. Validate the Wazuh configuration:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

5. If validation succeeds, restart the manager:

```bash
sudo systemctl restart wazuh-manager
```

6. Verify that the manager is active:

```bash
sudo systemctl is-active wazuh-manager
```

Check the manager logs if validation or startup fails.

**Do not run the full installer just to update rules and decoders.** Use the targeted deployment procedure to avoid unnecessary changes to the server.

## Endpoint Connection

After the Fedora Wazuh server is running:

1. Confirm the current Fedora manager IP.
2. Install the Wazuh Agent on Ubuntu.
3. Install the Wazuh Agent on Windows.
4. Configure each agent to communicate with the current manager IP.
5. Enroll and start the agents.
6. Verify their status using `agent_control -l` and the dashboard.

Kali is used as the authorized testing machine and does not need to be enrolled as an agent unless a separate monitoring requirement is defined.

## Testing Plan

### Before connecting endpoints

- Validate custom rule structure and unique IDs.
- Validate custom decoder structure.
- Use `wazuh-logtest` with representative SSH failure logs.
- Test Linux firewall decoder and port-scan rules with representative log samples.
- Test Windows firewall decoder with representative `pfirewall.log` samples.

### After connecting endpoints

- Verify that Windows and Ubuntu agents are active.
- Verify that their logs reach the Wazuh Manager.
- Perform controlled SSH brute-force simulations.
- Perform controlled network port-scan simulations.
- Verify detection alerts in the Wazuh Dashboard.
- Test active response separately and only on authorized lab systems.

Simulated log tests verify rule processing, not real endpoint collection or actual blocking.

## Documentation

- [Shared Contract](docs/contract.md)
- [Architecture](docs/architecture.md)
- [Installation](docs/install.md)
- [Configuration](docs/configuration.md)
- [Testing](docs/testing.md)
- [Attack Simulation](docs/attack-simulation.md)
- [False Positives Guide](docs/false-positives.md)
- [Demo Guide](docs/demo-guide.md)
- [Contributing](docs/contributing.md)

## Security Notes

- Never commit passwords, API keys, agent keys, private certificates, or sensitive logs.
- Use approved threat intelligence sources.
- Keep allowlists updated before enabling active response.
- Test blocking actions in an isolated, authorized lab.
- Review detection results and false positives before production use.
- Do not expose management services to untrusted networks.

All configuration and data examples must be reviewed and adapted to the actual environment before use.