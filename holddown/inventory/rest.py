"""One request to the REST API of NetBox or Nautobot, for what Holddown writes there."""
import json
import ssl
import urllib.error
import urllib.request

from . import Inventory

TIMEOUT = 10        # seconds one request to the source gets


def call(source, settings, path, body=None, method=None):
    """The answer to one request, with the address and token of the settings' `env_file`.
    What is added has to be answered with 201: a redirect turns a POST into a GET, which
    succeeds and writes nothing."""
    env, name = Inventory(settings).environment(), source.upper()
    url, token = env.get(f"{name}_URL"), env.get(f"{name}_TOKEN")
    if not url or not token:
        raise RuntimeError(f"{name}_URL and {name}_TOKEN are not set (see env_file)")
    verify = str(env.get(f"{name}_VERIFY_SSL", "true")).lower() not in ("false", "0", "no")
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    request = urllib.request.Request(
        url.rstrip("/") + path, json.dumps(body).encode() if body is not None else None,
        {"Authorization": f"{scheme} {token}", "Accept": "application/json",
         "Content-Type": "application/json"}, method=method)
    context = None if verify else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT, context=context) as reply:
            if request.get_method() == "POST" and reply.status != 201:
                raise RuntimeError(f"{source} answered {reply.status} and wrote nothing")
            return json.load(reply)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"{source} answered {error.code} {error.reason}") from error
