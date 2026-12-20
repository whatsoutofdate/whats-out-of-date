"""ntfy and webhook channels, against a local HTTP server that records what it is sent."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import notify

EVENTS = [
    {"kind": "cve", "kev": 1, "severity": "CRITICAL", "title": "Plex: CVE-2099-0001 (exploited)"},
    {"kind": "release", "kev": 0, "severity": "", "title": "Mealie 3.0.0 released"},
]


@pytest.fixture
def server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            seen.append({"path": self.path, "headers": dict(self.headers), "json": json.loads(body)})
            self.send_response(403 if self.path.startswith("/denied") else 200)
            self.end_headers()
            self.wfile.write(b"nope" if self.path.startswith("/denied") else b"{}")

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}", seen
    httpd.shutdown()


def test_ntfy_publishes_to_the_topic(server):
    base, seen = server
    notify.ntfy({"url": base + "/my-topic", "token": "tk"}, "Title", "Body", "http://pw", urgent=True)
    assert seen[0]["path"] == "/"
    assert seen[0]["json"] == {"topic": "my-topic", "title": "Title", "message": "Body", "priority": 5, "click": "http://pw"}
    assert seen[0]["headers"]["Authorization"] == "Bearer tk"


def test_ntfy_needs_a_topic_in_the_url():
    with pytest.raises(ValueError, match="topic address"):
        notify.ntfy({"url": "https://ntfy.sh"}, "t", "m")


@pytest.mark.parametrize("fmt, expected", [
    ("json", {"title": "T", "message": "M", "url": "http://pw", "priority": 5}),
    ("discord", {"content": "**T**\nM\nhttp://pw"}),
    ("slack", {"text": "*T*\nM\nhttp://pw"}),
])
def test_webhook_formats(server, fmt, expected):
    base, seen = server
    notify.webhook({"url": base + "/hook", "format": fmt, "headers": {"X-Gotify-Key": "k"}}, "T", "M", "http://pw")
    assert seen[0]["json"] == expected and seen[0]["headers"]["X-Gotify-Key"] == "k"


def test_webhook_errors_do_not_reveal_the_address(server):
    base, _ = server
    with pytest.raises(ValueError) as err:
        notify.webhook({"url": base + "/denied/secret-token"}, "T", "M")
    assert "HTTP 403" in str(err.value) and "secret-token" not in str(err.value)
    with pytest.raises(ValueError) as err:
        notify.webhook({"url": "http://127.0.0.1:9/secret-token"}, "T", "M")
    assert "secret-token" not in str(err.value)


def test_pushes_reach_ntfy_and_webhook_with_their_own_event_filters(load, server):
    base, seen = server
    e = load(f"""
        settings:
          base_url: http://pw
          notify:
            ntfy: {{url: "{base}/alerts", events: [kev]}}
            webhook:
              - {{url: "{base}/all", events: [kev, release]}}
              - {{url: "", events: [kev]}}
        items: []
        """)
    assert e.config_error == ""
    e.db.meta_set("baseline_done", "1")
    e._push(EVENTS)
    assert [s["path"] for s in seen] == ["/", "/all"]
    assert seen[0]["json"]["priority"] == 5 and "Mealie" not in seen[0]["json"]["message"]
    assert "Mealie" in seen[1]["json"]["message"] and seen[1]["json"]["priority"] == 8


def test_first_run_only_pushes_exploited_cves(load, server):
    base, seen = server
    e = load(f"""
        settings: {{notify: {{webhook: {{url: "{base}/all", events: [kev, release]}}}}}}
        items: []
        """)
    e._push(EVENTS)
    assert len(seen) == 1 and "Mealie" not in seen[0]["json"]["message"]
