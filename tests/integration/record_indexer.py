#!/usr/bin/env python3
"""Record the answers of the indexer as test fixtures (as site user, in the site).

record_indexer.py HOST MAJOR PASSWORD_FILE AGENT_NAME...

Uses the queries of the special agent with the indexer user 'checkmk'.
"""

import importlib.machinery
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def main():
    host, major, password_file, *names = sys.argv[1:]
    path = str(ROOT / "plugins/wazuh/libexec/agent_wazuh")
    loader = importlib.machinery.SourceFileLoader("agent_wazuh", path)
    agent = importlib.util.module_from_spec(importlib.util.spec_from_loader("agent_wazuh", loader))
    loader.exec_module(agent)

    class Recorder(agent.IndexerClient):
        def _json(self, response):
            body = super()._json(response)
            kind = response.url.split("/")[3].split("*")[0].rstrip("-")
            out = ROOT / f"tests/fixtures/v{major}/{kind}.json"
            out.write_text(json.dumps(body, indent=1, sort_keys=True) + "\n")
            print(out.name)
            return body

    password = Path(password_file).read_text()
    queries = agent.IndexerQueries(Recorder(host, 9200, "checkmk", password, False, 30), int(major))
    queries.vulnerabilities(names, True)
    queries.alerts(names)
    if int(major) >= 5:
        queries.sca(names)


if __name__ == "__main__":
    main()
