# Installation

How to connect Checkmk to Wazuh: open the ports, create two users that may only read, install the package, create the rule.

- [1. Network ports](#1-network-ports)
- [2. API user](#2-api-user)
- [3. Indexer user](#3-indexer-user)
- [4. TLS certificates](#4-tls-certificates)
- [5. Install the package](#5-install-the-package)
- [6. Set up Checkmk](#6-set-up-checkmk)
- [Wazuh cluster](#wazuh-cluster)
- [Troubleshooting](#troubleshooting)
- [Upgrading from 0.0.5](#upgrading-from-005)

Replace the names in `<...>` by your own. Menu names of Wazuh are those of the versions 4.14 and 5.0.

## 1. Network ports

The Checkmk server opens all connections. Nothing has to be opened on the monitored hosts.

| From | To | Port | Needed for |
|------|----|------|------------|
| Checkmk server | Wazuh manager (server API) | TCP 55000 | everything |
| Checkmk server | Wazuh indexer | TCP 9200 | vulnerabilities, alerts, on 5.0 also SCA |

The indexer is optional. Without it, all other services work, and you can skip its steps. The server API cannot replace it, because it does not have these data.

**Open both ports only for the Checkmk server.** The indexer holds all security data of your hosts.

### Port 55000: server API

- **Wazuh 4.14 and Wazuh in Docker**: reachable from other hosts by default.
- **Wazuh 5.0, all components on one host with the installation assistant**: the API only listens on the host itself, unless it was installed with `-ap` or `--api-san`. In `/var/wazuh-manager/api/configuration/api.yaml`, set

  ```yaml
  host: ['0.0.0.0', '::']
  ```

  and run `systemctl restart wazuh-manager`.

### Port 9200: indexer installed from packages

If everything runs on one host, the indexer usually only listens on `127.0.0.1`. In `/etc/wazuh-indexer/opensearch.yml`, set the address of the host:

```yaml
network.host: "<INDEXER_ADDRESS>"
```

Then run `systemctl restart wazuh-indexer`. The manager and the dashboard must be able to reach the indexer at this address too: check their configuration if they use `127.0.0.1`, and that the certificate of the indexer contains the address. In a cluster, this value is already set.

### Port 9200: indexer in Docker

- **5.0**: the official `docker-compose.yml` does not publish the port. Add it to the service `wazuh.indexer`:

  ```yaml
    wazuh.indexer:
      ports:
        - "<DOCKER_HOST_ADDRESS>:9200:9200"
  ```

  Then run `docker compose up -d wazuh.indexer` in the same directory. This creates the container again; the data stays in its volume, but the indexer is not available for a short time.
- **4.14**: the port is already published, on all addresses of the host.

Ports published by Docker bypass the rules of `ufw`. Limit the access in the chain `DOCKER-USER` or on a firewall in front of the host.

### Check

On the Checkmk server:

```bash
curl -sk -o /dev/null -w '%{http_code}\n' https://<MANAGER>:55000/
curl -sk -o /dev/null -w '%{http_code}\n' https://<INDEXER>:9200/
```

Both must print `401`: the port is open and a login is required. `000` means that there is no connection.

## 2. API user

The user needs these roles of the server API:

| Wazuh | Roles |
|-------|-------|
| 5.0 | `readonly` (built in) |
| 4.14 | `readonly` (built in) and a role of your own with the policy `task_status_task`, because `readonly` may not read tasks |

This is a user of the server API, not one of the dashboard or the indexer. Create it with an administrator of the API, by default `wazuh`. For the password, use only printable ASCII characters without spaces, and for the commands below no `"` and no `\`.

```bash
API=https://<MANAGER>:55000
TOKEN=$(curl -sk -u <API_ADMIN> -X POST "$API/security/user/authenticate?raw=true")
api() { curl -sk -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; echo; }

# Create the user, the answer contains its ID
read -rsp 'New password: ' PW; echo
printf '{"username": "checkmk", "password": "%s"}' "$PW" | api -X POST "$API/security/users" -d @-

# Assign the role readonly, it has the ID 2
api -X POST "$API/security/users/<USER_ID>/roles?role_ids=2"
```

On 4.14 also:

```bash
# Create the role, the answer contains its ID
api -X POST "$API/security/roles" -d '{"name": "checkmk_tasks"}'
# Find out the ID of the policy
api "$API/security/policies?search=task_status_task"
# Connect policy, role and user
api -X POST "$API/security/roles/<ROLE_ID>/policies?policy_ids=<POLICY_ID>"
api -X POST "$API/security/users/<USER_ID>/roles?role_ids=<ROLE_ID>"
```

The commands are for `bash`. The token is valid for 15 minutes.

### Permissions in detail

If `readonly` allows too much for you, a role of your own with these actions is enough. If one is missing, the services in this row get no data, and *Wazuh API* names the refused query.

| Action | Wazuh | Used for |
|--------|-------|----------|
| `agent:read` | 4.14, 5.0 | Agents, Agents Outdated, all data of the hosts |
| `cluster:status`, `cluster:read` | 4.14, 5.0 | Cluster; on 5.0 also Manager, Node Readiness, TLS Certificate, Daemons, Logs |
| `manager:read` | 4.14 | Manager, Daemons, Logs |
| `rules:read`, `decoders:read` | 4.14 | Ruleset |
| `task:status` | 4.14 | Tasks |
| `sca:read` | 4.14 | SCA |
| `syscheck:read` | 4.14 | Syscheck |

## 3. Indexer user

The indexer has its own users; the API user does not work here. The user needs one role with the index permission `read` for these indices, and no cluster permissions:

| Index pattern | Wazuh | Used for |
|---------------|-------|----------|
| `wazuh-states-vulnerabilities*` | 4.14, 5.0 | Vulnerabilities |
| `wazuh-states-inventory-packages*` | 4.14, 5.0 | Tells "no vulnerabilities" from "never scanned" |
| `wazuh-alerts-4.x-*` | 4.14 | Alerts |
| `wazuh-findings-v5-*` | 5.0 | Alerts |
| `wazuh-states-sca*` | 5.0 | SCA |

You can enter all five patterns regardless of the version. Then nothing has to be changed when Wazuh is upgraded.

### In the dashboard

Menu ☰ > *Indexer management* > *Users and data access* (5.0) or *Security* (4.14):

1. *Internal users* > *Create internal user*: name `checkmk` and a password. Leave *Backend role* empty.
2. *Roles* > *Create role*: name `checkmk`, under *Index permissions* the patterns above with the permission `read`.
3. Open the role, tab *Mapped users* > *Manage mapping*: add the user `checkmk`.

**Do not forget step 3.** A name in the field *Backend role* does not assign the role, and every query is refused with HTTP 403.

### Or with the REST API

As administrator of the indexer, by default `admin`:

```bash
INDEXER=https://<INDEXER>:9200/_plugins/_security/api

curl -k -u admin -X PUT "$INDEXER/roles/checkmk" -H 'Content-Type: application/json' -d '{
  "index_permissions": [{
    "index_patterns": [
      "wazuh-states-vulnerabilities*", "wazuh-states-inventory-packages*",
      "wazuh-states-sca*", "wazuh-findings-v5-*", "wazuh-alerts-4.x-*"
    ],
    "allowed_actions": ["read"]
  }]
}'

read -rsp 'New password: ' PW; echo
printf '{"password": "%s", "opendistro_security_roles": ["checkmk"]}' "$PW" |
  curl -k -u admin -X PUT "$INDEXER/internalusers/checkmk" -H 'Content-Type: application/json' -d @-
```

An existing role or user `checkmk` is overwritten.

### Check

```bash
curl -k -u checkmk "https://<INDEXER>:9200/wazuh-states-vulnerabilities*/_count"
```

The answer contains `"count"`. `401` means a wrong password, `403` that the role is missing or not mapped.

## 4. TLS certificates

Checkmk verifies the certificates of the API and the indexer. This needs two things:

1. **Checkmk trusts the CA**: add its certificate at *Setup > General > Global settings > Site management > Trusted certificate authorities for SSL*.
2. **The certificate contains the address** that the rule uses. If it only contains a host name, enter this name as *API address* or *Indexer address*.

| Certificate | Wazuh | Where to find it |
|-------------|-------|------------------|
| API | 5.0 | `/etc/wazuh-manager/certs/apid.pem`, issued by the CA in `/etc/wazuh-manager/export/ca.pem` |
| API | 4.14 | `/var/ossec/api/configuration/ssl/server.crt`, self-signed; replace it by one of your own CA |
| Indexer | 4.14, 5.0 | `/etc/wazuh-indexer/certs/`, issued by the CA that was used for the installation |

In Docker, the certificates usually only contain the names of the containers, for example `wazuh.manager` and `wazuh.indexer`.

For a test, the verification can be switched off in the rule, separately for API and indexer. Do not do this in production: the passwords could then be intercepted.

## 5. Install the package

Requires Checkmk 2.5.0 or later. Download the MKP from the [releases page](https://github.com/chexma/checkmk_plugin_wazuh/releases/latest) and install it as site user:

```bash
mkp add wazuh-<VERSION>.mkp
mkp enable wazuh <VERSION>
```

In the commercial editions, this is also possible at *Setup > Maintenance > Extension packages*.

## 6. Set up Checkmk

1. **Create a host** for the Wazuh manager. In its properties, set *Checkmk agent / API integrations* to *Configured API integrations, no Checkmk agent*. If a Checkmk agent runs there, choose *Configured API integrations and Checkmk agent*.

2. **Create a rule** for this host at *Setup > Agents > Other integrations > Wazuh SIEM/XDR*:

   | Option | Meaning |
   |--------|---------|
   | API address | Host name or IP address of the API; default is the IP address of the host |
   | Cluster node | Only for workers, see [Wazuh cluster](#wazuh-cluster) |
   | API port, timeout | Default 55000 and 30 seconds per query |
   | API username, password | The user of step 2 |
   | Disable SSL certificate verification | See step 4 |
   | Create piggyback data for disconnected agents | Hosts for agents that are not connected |
   | Include active agents in piggyback | Hosts for connected agents; **needed for all security data** |
   | Collect SCA data, Collect Syscheck data | Only for 4.14 |
   | Wazuh indexer | Address, port and the user of step 3; the default address is that of the API |
   | Query ... every | How often slowly changing data is queried, see the [reference](reference.md#query-intervals) |

3. **Create the hosts of the agents**, if they are not in Checkmk yet. The data is assigned by name: the name of the agent in lower case, with everything but letters, digits and `-` replaced by `-`. The agent `web_1.example` belongs to the host `web-1-example`. If your hosts have other names, use the rule *Host name translation for piggybacked hosts*.

4. **Run a service discovery** on the manager first, then on the hosts of the agents, and activate the changes.

5. **Check the result**: the service *Wazuh API* must be OK. If a query fails, it names the query and the reason.

## Wazuh cluster

One host for the master is enough for the services of the whole cluster.

- **Workers**: to monitor them too, create a host per worker with a rule of its own. *API address* is the master, *Cluster node* the name of the worker. Workers of Wazuh 5.0 have no API of their own. These hosts get only the services of their node; *Wazuh Manager* is CRIT if the node is not connected.
- **Missing nodes**: a stopped worker simply disappears from the list of Wazuh. Set the expected number of nodes in the rule for *Wazuh Cluster* to get an alert.

## Troubleshooting

If the API is not reachable or the login fails, the service *Check_MK* of the manager host reports it. All other errors are in the details of *Wazuh API*.

| Message | Cause |
|---------|-------|
| `Cannot connect to ...` | Port closed or wrong address, see step 1 |
| `TLS error for ...` | CA not trusted, or the certificate does not contain the address, see step 4 |
| `HTTP 401` | Wrong user or password. API and indexer have different users |
| `HTTP 403` | Permission missing: step 2 for the API, step 3 for the indexer |
| `the API user has no permission for agent:read` | Role `readonly` missing, see step 2 |
| `HTTP 429` | Limit of the API reached, see [many agents](reference.md#many-agents) |
| `the vulnerability detection of Wazuh is switched off` | Switch it on in Wazuh, or deselect *Open vulnerabilities* in the rule |
| No services on the hosts of the agents | *Include active agents in piggyback* not selected, or other host names, see step 6 |

To run the special agent by hand, as site user:

```bash
~/local/lib/python3/cmk_addons/plugins/wazuh/libexec/agent_wazuh --help
```

A password on the command line is visible to all users of the server. With `--vulnerabilities-interval 0 --scans-interval 0`, no stored data is used.

## Upgrading from 0.0.5

- Existing rules keep working. Checkmk 2.4 is no longer supported.
- Counters of the daemons are now rates with new metric names; the graphs of the old counters end.
- The queue usage is now a real percentage and the service can alert. For analysisd it was too low by a factor of 100, for remoted it was a number of messages. The metric names are the same, so old values in the graphs have the old scale.
- The password no longer appears in the process list of the Checkmk server.
- Run a service discovery to get the new services.
