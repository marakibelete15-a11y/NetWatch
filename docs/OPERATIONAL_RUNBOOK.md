# NetWatch Operational Runbook

## Central manager IP
The current manager IP is a deployment value, not a committed private secret: `10.54.175.191`. It may change after a hotspot or DHCP change.
Manager IP is centralized in `/etc/netwatch/netwatch.conf` and must also be present in the deployment allowlist.

Fedora server update:

```bash
sudo install -d -m 750 /etc/netwatch
sudo sed -i 's/^NETWATCH_MANAGER_IP=.*/NETWATCH_MANAGER_IP=<NEW_MANAGER_IP>/' /etc/netwatch/netwatch.conf
sudo sed -i '/^[[:space:]]*#/!{/^[[:space:]]*$!p}' /var/ossec/etc/lists/allowlist
```

Add the exact address to `/var/ossec/etc/lists/allowlist` and endpoint allowlists; never add an entire network unless that network is intentionally trusted.

## Authoritative allowlists
- Repository source: `manager/lists/allowlist`
- Fedora manager: `/var/ossec/etc/lists/allowlist`
- Ubuntu endpoint: `/var/ossec/etc/lists/allowlist`
- Windows endpoint: `C:\ProgramData\NetWatch\allowlist.txt`
- `active-response/allowlist.example` is documentation/example only.

## PowerShell requirements
Use Windows PowerShell 5.1 or PowerShell 7 on Windows. Administrator privileges are required. Windows Defender Firewall rule cmdlets must be available. Scheduled Tasks require the Windows Task Scheduler service.

## Linux temporary expiration
Timed blocks use `systemd-run` transient timers. Record and test reboot behavior on the real endpoint.

## Rollback
Manager configuration:

```bash
sudo cp /var/ossec/etc/ossec.conf.bak.<timestamp> /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-manager
```

Remove NetWatch state and rules only through the supplied manual unblock command; do not flush unrelated firewall chains.

```bash
sudo /var/ossec/active-response/bin/netwatch-block.sh list
sudo /var/ossec/active-response/bin/netwatch-block.sh unblock <IP>
```

## Testing
Run only in the development host, never against live addresses:

```bash
python3 -m pytest -v tests/unit/
bash -n scripts/*.sh active-response/linux/netwatch-block.sh
```
