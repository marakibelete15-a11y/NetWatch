# NetWatch SRS Compliance Checklist

This checklist maps the shared contract and project requirements to implementation and verification status. Status is based on source and automated validation only.

| Requirement area | Implementation | Status | Verification |
|---|---|---|---|
| CTI feeds | `cti/main.py`, `cti/parser.py`, `cti/config.example.yaml` | Complete / live API requires credentials | Unit parser and failure tests |
| IP validation | `cti/validator.py` | Complete | 29+ Python unit tests |
| Atomic CDB updates | `cti/cdb_writer.py` | Complete | Atomic write tests |
| Watchlist state | `watchlist/watchlist_manager.py` | Complete with live persistence testing remaining | Deduplication and CLI tests |
| Linux AR | `active-response/linux/netwatch-block.sh` | Implemented; endpoint testing required | Bash syntax and static regression tests |
| Windows AR | `active-response/windows/netwatch-block.ps1` | Implemented; Windows testing required | Static test; live syntax test remaining |
| Central allowlist | `manager/lists/allowlist`, `active-response/allowlist.example` | Implemented | Allowlist unit tests; live CIDR testing remaining |
| Wazuh rules | `manager/rules/local_rules.xml` | XML valid; live logtest remaining | XML validation |
| Wazuh decoders | `manager/decoders/local_decoder.xml` | XML structure corrected | Live wazuh-logtest required |
| Dashboard | `dashboards/exports/netwatch.example.ndjson` | Structure and NDJSON validated | Live Dashboard import required |
| Agent installation | `scripts/install-agent-linux.sh`, `scripts/install-agent-windows.ps1` | Implemented; live test remaining | Static checks |
| Manager installation | `scripts/install-manager.sh`, `scripts/merge-ossec-conf.sh` | Implemented; live test remaining | Static and XML checks |

## Live-testing requirements
- Wazuh `wazuh-logtest` and `wazuh-analysisd -t`
- Ubuntu iptables/nftables add/delete/reboot tests
- Windows Defender Firewall add/delete/Scheduled Task/reboot tests
- Dashboard object import and field verification
- Agent registration/reconnection after manager IP changes
