# Wazuh CheckMK Plugin

Monitors [Wazuh](https://wazuh.com/) SIEM/XDR with Checkmk: the Wazuh installation itself and the security state of every host with a Wazuh agent.

## What it monitors

- **Wazuh itself**: API, processes, cluster, daemons and their queues, logs, certificate, number and state of the agents
- **Every host with a Wazuh agent**: state of the agent, open vulnerabilities, severe alerts, results of the security configuration assessment (SCA), on Wazuh 4.14 also the file integrity scan

All services have rules for their levels, and graphs where they make sense. The special agent queries Wazuh over the network, nothing has to be installed on the Wazuh server or the hosts.

## Requirements

- Checkmk 2.5.0 or later
- Wazuh 4.14 or 5.0, the version is detected automatically
- Access from the Checkmk server to the Wazuh server API and, for vulnerabilities and alerts, to the Wazuh indexer, each with a user that may only read

Both versions of Wazuh are supported. Version 4.14 gets corrections, new features are made for 5.x.

## Installation

Download the MKP from the [releases page](https://github.com/chexma/checkmk_plugin_wazuh/releases/latest) and follow the **[installation guide](docs/installation.md)**. It describes the network ports, the users and roles in Wazuh, the certificates and the setup in Checkmk.

## Documentation

| Document | Content |
|----------|---------|
| [Installation](docs/installation.md) | Ports, users and roles, certificates, rule, cluster, troubleshooting |
| [Reference](docs/reference.md) | All services, default levels, query intervals, large environments |
| [Changelog](Changelog.md) | Changes per version |

## Development

`tests/` runs without Wazuh, on recorded answers. `tests/integration/` starts real Wazuh clusters in Docker; see the comments in the scripts.

## License

GPL 2.0
