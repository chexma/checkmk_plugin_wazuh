"""Special agent: API client (login, errors, paging)."""

import json

import pytest
import requests


def response(status, body):
    resp = requests.Response()
    resp.status_code = status
    resp._content = json.dumps(body).encode()
    return resp


class FakeSession:
    """Answers requests from a function (method, path, params) -> (status, body)."""

    def __init__(self, handler):
        self.handler = handler
        self.headers = {}
        self.calls = []

    def request(self, method, url, params=None, auth=None, timeout=None, verify=None):
        path = url.split(":55000", 1)[1]
        self.calls.append((method, path, params))
        if path == "/security/user/authenticate":
            return response(200, {"data": {"token": f"token{len(self.calls)}"}})
        return response(*self.handler(method, path, params))

    @property
    def logins(self):
        return sum(1 for _m, path, _p in self.calls if path == "/security/user/authenticate")


@pytest.fixture
def make_client(agent):
    def _make(handler, address="wazuh"):
        client = agent.WazuhClient(address, 55000, "monitoring", "s3cret-Pw", True, 30)
        client.session = FakeSession(handler)
        return client

    return _make


def test_get_logs_in_once(make_client):
    client = make_client(lambda *_: (200, {"data": {"ok": 1}}))
    client.get("/a")
    client.get("/b")
    assert client.session.logins == 1


def test_expired_token_logs_in_again_once(agent, make_client):
    answers = iter([(401, {"detail": "Invalid token"}), (200, {"data": {}})])
    client = make_client(lambda *_: next(answers))
    assert client.get("/a") == {"data": {}}
    assert client.session.logins == 2

    client = make_client(lambda *_: (401, {"detail": "Invalid token"}))
    with pytest.raises(agent.WazuhError, match="Invalid token"):
        client.get("/a")
    assert client.session.logins == 2


@pytest.mark.parametrize(
    "status, body, expected",
    [
        (403, {"title": "Permission Denied", "detail": "Permission denied"}, "HTTP 403.*denied"),
        (404, {"title": "Not Found", "detail": "404: Not Found"}, "HTTP 404"),
        (500, {"title": "Internal Error"}, "HTTP 500: Internal Error"),
    ],
)
def test_http_errors_carry_the_api_message(agent, make_client, status, body, expected):
    client = make_client(lambda *_: (status, body))
    with pytest.raises(agent.WazuhError, match=expected) as error:
        client.get("/a")
    assert "s3cret-Pw" not in str(error.value)


def test_rate_limit_is_its_own_error(agent, make_client):
    client = make_client(lambda *_: (429, {"detail": "Maximum number of requests"}))
    with pytest.raises(agent.RateLimited):
        client.get("/a")


def test_connection_error_is_readable(agent, make_client):
    client = make_client(None)

    def refuse(*_args, **_kwargs):
        raise requests.ConnectionError("refused")

    client.session.request = refuse
    with pytest.raises(agent.WazuhError, match="Cannot connect to https://wazuh:55000"):
        client.get("/a")


def test_items_raises_when_everything_failed(agent, make_client):
    """Wazuh answers HTTP 200 with failed_items when the user lacks permissions."""
    body = {
        "data": {
            "affected_items": [],
            "total_affected_items": 0,
            "failed_items": [
                {"error": {"code": 4000, "message": "Permission denied"}, "id": ["x"]}
            ],
        },
        "error": 1,
    }
    client = make_client(lambda *_: (200, body))
    with pytest.raises(agent.WazuhError, match="Permission denied"):
        client.items("/a")


def test_items_empty_list_is_no_error(make_client):
    body = {"data": {"affected_items": [], "total_affected_items": 0, "failed_items": []}}
    assert make_client(lambda *_: (200, body)).items("/a") == []


def test_paged_reads_all_agents(make_client):
    agents = [{"id": f"{i:04}"} for i in range(1201)]

    def handler(_method, _path, params):
        page = agents[params["offset"] : params["offset"] + params["limit"]]
        return 200, {"data": {"affected_items": page, "total_affected_items": len(agents)}}

    client = make_client(handler)
    assert client.paged("/agents") == agents
    assert len(client.session.calls) == 1 + 3  # login + three pages


def test_ipv6_address_gets_brackets(agent):
    client = agent.WazuhClient("fe80::1", 55000, "u", "p", True, 30)
    assert client.base_url == "https://[fe80::1]:55000"


@pytest.mark.parametrize("verify, expected", [(False, False), (True, "/site/ca.crt")])
def test_cert_check_option_wins_over_the_environment(agent, monkeypatch, verify, expected):
    """A Checkmk site sets REQUESTS_CA_BUNDLE, which overrides Session.verify."""
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/site/ca.crt")
    seen = []

    class Adapter(requests.adapters.BaseAdapter):
        def send(self, request, verify=None, **_kwargs):
            seen.append(verify)
            answer = response(200, {"data": {"token": "t"}})
            answer.request, answer.url = request, request.url
            return answer

        def close(self):
            pass

    client = agent.WazuhClient("wazuh", 55000, "monitoring", "s3cret-Pw", verify, 30)
    client.session.mount("https://", Adapter())
    client.get("/")
    assert seen == [expected, expected]
