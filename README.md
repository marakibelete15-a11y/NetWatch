<!-- Purpose: Repository overview and entry point for the NetWatch university SOC-as-a-Service project. Runs on: Any machine with a Markdown viewer; project components run on the machines described below. -->
# NetWatch

NetWatch is a Wazuh-based SOC-as-a-Service university project skeleton. It documents an example deployment and provides safe placeholders for configuration, CTI processing, watchlist handling, and controlled response.

## Architecture overview

Windows and Ubuntu endpoints send security telemetry to the Wazuh manager. Manager rules and decoders identify events; the CTI Python pipeline retrieves and validates configured feeds and prepares manager CDB list inputs. The Python watchlist component reads alert data and maintains watchlist state. Optional active response scripts are intended for explicitly authorized lab hosts with allowlist checks. Dashboard exports and test evidence are placeholders only.

```text
Windows / Ubuntu agents → Wazuh manager → alerts → watchlist service
                                      ↑                 ↓
                                  CTI pipeline     authorized response
```

## Prerequisites

- Fedora Linux host for the Wazuh manager and Linux services; Windows and Ubuntu lab endpoints for their respective agent examples.
- A compatible Wazuh manager and agents installed and configured separately.
- Python 3 and pip for CTI/watchlist utilities; install dependencies from `requirements.txt`.
- Bash on Linux and PowerShell on Windows for the corresponding scripts.
- A controlled university lab, approved test systems, and operator authorization before enabling response actions.

## Documentation

- [Shared Contract](docs/contract.md)
- [Architecture](docs/architecture.md)
- [Installation](docs/install.md)
- [Configuration](docs/configuration.md)
- [Testing](docs/testing.md)
- [Attack simulation](docs/attack-simulation.md)
- [False positives guide](docs/false-positives.md)
- [Demo guide](docs/demo-guide.md)
- [Contributing](docs/contributing.md)

All configuration and data in this skeleton are placeholders. Replace them only with reviewed, environment-specific values; never commit secrets, agent keys, logs, or real IP lists.
