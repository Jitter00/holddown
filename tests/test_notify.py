"""Notifications: which audit records call for one, what it says, and how it is sent."""
import asyncio
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from holddown import notify

GLASS = {"event": "break-glass", "user": "alice", "router": "vsrx1", "approver": "alice",
         "request": "ab12cd34", "hash": "7a43d556", "reason": "peer down, nobody else on call"}
DIFFERS = {"event": "commit-differs", "user": "alice", "router": "srl1", "hash": "62f7ece6",
           "note": "the change list of the commit is not the change list of the dry run",
           "timer": 30, "planned": "insert / a\ninsert / b", "committed": "insert / a"}


@pytest.mark.parametrize("record,name,words", [
    (GLASS, "break-glass", ["vsrx1", "alice approved", "ab12cd34", "nobody else on call"]),
    (DIFFERS, "commit-differs", ["srl1", "alice's agent", "62f7ece6", "rolls back"]),
    ({**DIFFERS, "timer": None}, "commit-differs", ["without a timer and stays"]),
    ({"event": "timer-expired", "router": "vsrx1", "hash": "7a43d556", "state": "still-in-place"},
     "not-rolled-back", ["vsrx1", "was not rolled back"]),
    ({"event": "timer-expired", "router": "vsrx1", "hash": "7a43d556", "state": "unclear",
      "note": "the dry run failed"}, "not-rolled-back", ["could not tell", "the dry run failed"]),
    ({"event": "approval-requested", "router": "vsrx1", "request": "ab12cd34"},
     "approval-requested", ["holddown show ab12cd34"]),
])
def test_what_a_person_is_told(record, name, words):
    found, text = notify.notice(record)
    assert found == name and all(word in text for word in words)
    # No configuration and no diff leave the audit log.
    assert "insert /" not in text


@pytest.mark.parametrize("record", [
    {"event": "timer-expired", "router": "vsrx1", "state": "rolled-back"},
    {"event": "decision", "tool": "confirm_commit", "verdict": "allow"},
    {"event": "notified", "notice": "break-glass"},
])
def test_what_nobody_is_told(record):
    assert notify.notice(record) is None


def test_names_and_reasons_go_out_as_one_plain_line():
    _, text = notify.notice({**GLASS, "router": "vsrx1\n@channel\x1b[2J", "reason": "x" * 500})
    assert "\n" not in text and "\x1b" not in text and len(text) < 500


@pytest.mark.parametrize("raw,complaint", [
    ({"command": "mail -s holddown ops"}, "is a list"),
    ({"webhook": "file:///etc/passwd"}, "http or https"),
    ({"events": ["break-glass"]}, "needs a webhook"),
    ({"command": ["true"], "events": ["everything"]}, "unknown notify event"),
])
def test_a_notify_section_that_cannot_work_stops_the_proxy_at_the_start(raw, complaint):
    with pytest.raises(SystemExit, match=complaint):
        notify.load(raw)


def test_no_notify_section_no_notifier():
    assert notify.load(None) is None
    assert notify.load({"command": ["true"]}).events == notify.DEFAULT


def test_a_command_gets_the_event_on_stdin(tmp_path):
    out = tmp_path / "got.json"
    keep = f"import sys; open({str(out)!r}, 'w').write(sys.stdin.read())"
    notifier = notify.Notifier(command=(sys.executable, "-c", keep))
    assert asyncio.run(notifier.send(GLASS)) == ("break-glass", [])
    got = json.loads(out.read_text())
    assert got["event"] == "break-glass" and got["router"] == "vsrx1" and "Holddown:" in got["text"]


def test_an_event_that_was_not_asked_for_is_not_sent(tmp_path):
    notifier = notify.Notifier(command=(sys.executable, "-c", "raise SystemExit(3)"),
                               events=("commit-differs",))
    assert asyncio.run(notifier.send(GLASS)) is None


def test_a_command_that_fails_is_an_error_not_an_exception():
    fail = "import sys; sys.stderr.write('no route'); raise SystemExit(3)"
    notifier = notify.Notifier(command=(sys.executable, "-c", fail))
    name, errors = asyncio.run(notifier.send(GLASS))
    assert name == "break-glass" and "exit 3" in errors[0] and "no route" in errors[0]
    missing = notify.Notifier(command=("/nonexistent/holddown-notify",))
    assert "command:" in asyncio.run(missing.send(GLASS))[1][0]


@pytest.fixture
def hook():
    """A local webhook: returns its address and the bodies it received. A path that ends
    in /broken answers 500."""
    bodies = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            bodies.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(500 if self.path.endswith("/broken") else 200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/services/SECRET", bodies
    server.shutdown()


def test_a_webhook_gets_the_text_and_nothing_else(hook):
    address, bodies = hook
    assert asyncio.run(notify.Notifier(webhook=address).send(DIFFERS)) == ("commit-differs", [])
    assert list(bodies[0]) == ["text"] and "srl1" in bodies[0]["text"]


def test_a_webhook_that_fails_is_reported_without_its_address(hook):
    address, _ = hook
    _, errors = asyncio.run(notify.Notifier(webhook=address + "/broken").send(DIFFERS))
    assert "webhook:" in errors[0] and "500" in errors[0] and "SECRET" not in errors[0]
