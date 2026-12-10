"""Where an agent's reason can come from when it is not on a router: the alerts, metrics
and logs of a monitoring system.

An agent that acts on an alert or a log line names the query that shows it. Holddown
runs that query itself, with its own access, and what comes back is what the approver is
shown. The policy lists the systems:

    events:
      prometheus:
        url: http://prometheus.example.net:9090
      logs:
        kind: loki
        url: https://loki.example.net
        token_env: LOKI_TOKEN      # the environment variable that holds a bearer token
        minutes: 30                # how far back a log query looks; 60 when not given

`kind` is `prometheus` or `loki`, and the entry's name when it is not given. The agent
gives the query and nothing else: the address and the token are the policy's.

A query holds when it returns something. For Prometheus that is one or more series of an
instant query, so a threshold belongs in the query (`rate(ifInErrors[5m]) > 10`), and a
firing alert is `ALERTS{alertname="BGPDown", alertstate="firing"}`. For Loki it is one or
more log lines, or series of a metric query, in the last `minutes`.
"""
import asyncio
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

KINDS = ("prometheus", "loki")
SECONDS = 10                # how long a source has to answer
QUERY_MAX = 500             # characters of a query


class Unread(Exception):
    """A source that could not be asked, or that did not take the query."""


@dataclass(frozen=True)
class Source:
    name: str
    kind: str
    url: str
    token_env: str = ""
    minutes: int = 60
    verify: bool = True


def load(raw):
    """The policy's `events` section as {name: Source}."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise SystemExit("holddown: the policy's `events` is a mapping of a name to a "
                         "source: its `url`, and its `kind` if the name is not one.")
    sources = {}
    for name, entry in raw.items():
        entry = entry if isinstance(entry, dict) else {}
        kind, url = str(entry.get("kind", name)), str(entry.get("url", "")).rstrip("/")
        minutes = entry.get("minutes", 60)
        if kind not in KINDS:
            raise SystemExit(f"holddown: events: {name}: `kind` is one of "
                             f"{', '.join(KINDS)}")
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            raise SystemExit(f"holddown: events: {name}: `url` is an http or https address")
        if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes < 1:
            raise SystemExit(f"holddown: events: {name}: `minutes` is a whole number, "
                             f"1 or more")
        sources[str(name)] = Source(str(name), kind, url, str(entry.get("token_env", "")),
                                    minutes, entry.get("verify_ssl") is not False)
    return sources


def _get(source, path, params):
    request = urllib.request.Request(
        f"{source.url}{path}?{urllib.parse.urlencode(params)}",
        headers={"Accept": "application/json"})
    token = os.environ.get(source.token_env, "") if source.token_env else ""
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    context = None
    if source.url.startswith("https") and not source.verify:
        context = ssl._create_unverified_context()      # noqa: S323  the policy's choice
    try:
        with urllib.request.urlopen(request, timeout=SECONDS, context=context) as reply:
            body = json.load(reply)
    except urllib.error.HTTPError as error:
        # Both systems answer a query they cannot parse with a 400 and say why.
        said = error.read(600).decode(errors="replace").strip()
        try:
            said = json.loads(said).get("error", said)
        except (ValueError, AttributeError):
            pass
        raise Unread(f"{error.code}: {said}"[:300]) from None
    except (OSError, ValueError) as error:
        raise Unread(type(error).__name__) from None
    if not isinstance(body, dict) or body.get("status") != "success":
        raise Unread(str((body or {}).get("error", "no result"))[:300]
                     if isinstance(body, dict) else "no result")
    return body.get("data") or {}


def _series(labels):
    labels = dict(labels or {})
    name = labels.pop("__name__", "")
    inner = ", ".join(f'{key}="{value}"' for key, value in sorted(labels.items()))
    return f"{name}{{{inner}}}" if inner else name or "{}"


def _when(seconds):
    return time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(float(seconds)))


def _lines(data):
    """What a query returned, a line for each series or log line, newest first where
    there is an order."""
    kind, result = data.get("resultType"), data.get("result") or []
    if kind == "vector":
        return [f"{_series(one.get('metric'))} = {one['value'][1]}" for one in result]
    if kind == "matrix":
        return [f"{_series(one.get('metric'))} = {one['values'][-1][1]}"
                for one in result if one.get("values")]
    if kind == "streams":
        found = [(int(stamp), f"{_when(int(stamp) / 1e9)} {_series(one.get('stream'))} "
                              f"{line}")
                 for one in result for stamp, line in one.get("values") or []]
        return [line for _, line in sorted(found, reverse=True)]
    raise Unread("the query returns a single value, which is there whatever the network "
                 "does: give one that returns series or log lines")


def _read(source, query, now):
    if source.kind == "prometheus":
        return _lines(_get(source, "/api/v1/query", {"query": query, "time": now}))
    # Loki leaves out a line stamped at `end`: a second more takes in one logged now.
    start, end = now - 60 * source.minutes, now + 1
    return _lines(_get(source, "/loki/api/v1/query_range", {
        "query": query, "start": f"{start}000000000", "end": f"{end}000000000",
        "limit": 20, "direction": "backward"}))


async def read(source, query, now=None):
    """The lines `query` returns from `source` right now; Unread when it cannot be asked.
    No line means the query holds nothing."""
    return await asyncio.to_thread(_read, source, query, int(now or time.time()))
