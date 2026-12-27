#!/usr/bin/env python3
"""Create a host with the Wazuh rule in the devcontainer's site (as site user).

checkmk_setup.py HOST ADDRESS USER PASSWORD_FILE [KEY=PYTHON_VALUE ...]

HOST gets the special agent rule, KEY=VALUE are more keys of that rule. Uses
the REST API like the GUI does, then activates the changes.
"""

import ast
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://localhost:5000/cmk/check_mk/api/1.0"


def call(method, path, body=None, headers=None):
    request = urllib.request.Request(
        BASE + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": "Bearer cmkadmin cmkadmin",
            "Accept": "application/json",
            "Content-Type": "application/json",
            **(headers or {}),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            text = response.read()
            return json.loads(text) if text else {}
    except urllib.error.HTTPError as exc:
        sys.exit(f"{method} {path}: {exc.code} {exc.read().decode()[:1500]}")


def main():
    host, address, user, password_file, *options = sys.argv[1:]
    hosts = {h["id"] for h in call("GET", "/domain-types/host_config/collections/all")["value"]}
    if host not in hosts:
        call(
            "POST",
            "/domain-types/host_config/collections/all",
            {
                "host_name": host,
                "folder": "/",
                "attributes": {
                    "tag_address_family": "no-ip",
                    "tag_agent": "special-agents",
                    "tag_piggyback": "auto-piggyback",
                },
            },
        )
    rules = call("GET", "/domain-types/rule/collections/all?ruleset_name=special_agents:wazuh")
    for rule in rules["value"]:
        if (rule["extensions"]["conditions"].get("host_name") or {}).get("match_on") == [host]:
            call("DELETE", f"/objects/rule/{rule['id']}", headers={"If-Match": "*"})
    password = Path(password_file).read_text()
    value = {
        "username": user,
        "password": ("cmk_postprocessed", "explicit_password", (f"wazuh-{host}", password)),
        **({"address": address} if address != "-" else {}),
        **{key: ast.literal_eval(raw) for key, raw in (o.split("=", 1) for o in options)},
    }
    call(
        "POST",
        "/domain-types/rule/collections/all",
        {
            "ruleset": "special_agents:wazuh",
            "folder": "/",
            "properties": {"disabled": False},
            "value_raw": repr(value),
            "conditions": {"host_name": {"match_on": [host], "operator": "one_of"}},
        },
    )
    run = call(
        "POST",
        "/domain-types/activation_run/actions/activate-changes/invoke",
        {"redirect": False, "sites": [], "force_foreign_changes": True},
        {"If-Match": "*"},
    )
    for _ in range(60):
        state = call("GET", f"/objects/activation_run/{run['id']}")["extensions"]
        if not state["is_running"]:
            break
        time.sleep(1)
    else:
        sys.exit("The activation did not finish within a minute")
    failed = [s for s in state.get("status_per_site") or [] if s["state"] != "success"]
    if failed:
        sys.exit(f"Activation: {failed}")
    print(f"{host}: rule active")


if __name__ == "__main__":
    main()
