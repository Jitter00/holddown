"""One request to the REST API of NetBox or Nautobot, for what Holddown writes there."""
import json
import ssl
import urllib.error
import urllib.request

from . import Inventory

TIMEOUT = 10        # seconds one request to the source gets


class Answered(RuntimeError):
    """The source answered with an error, or without writing what it was asked to."""

    def __init__(self, text, code):
        super().__init__(text)
        self.code = code


def call(source, settings, path, body=None, method=None):
    """The answer to one request, with the address and token of the settings' `env_file`.
    What is added has to be answered with 201: a redirect turns a POST into a GET, which
    succeeds and writes nothing. (GraphQL's POST adds nothing.) None for an answer with no
    body, as that to a DELETE."""
    env, name = Inventory(settings).environment(), source.upper()
    url, token = env.get(f"{name}_URL"), env.get(f"{name}_TOKEN")
    if not url or not token:
        raise RuntimeError(f"{name}_URL and {name}_TOKEN are not set in the environment "
                           f"or in env_file")
    verify = str(env.get(f"{name}_VERIFY_SSL", "true")).lower() not in ("false", "0", "no")
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    request = urllib.request.Request(
        url.rstrip("/") + path, json.dumps(body).encode() if body is not None else None,
        {"Authorization": f"{scheme} {token}", "Accept": "application/json",
         "Content-Type": "application/json"}, method=method)
    context = None if verify else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT, context=context) as reply:
            wanted = {"POST": 201, "DELETE": 204}.get(request.get_method())
            if (wanted and reply.status != wanted
                    and not path.startswith("/api/graphql/")):
                raise Answered(f"{source} answered {reply.status} and wrote nothing",
                               reply.status)
            text = reply.read()
            return json.loads(text) if text.strip() else None
    except urllib.error.HTTPError as error:
        # On 400 it says what is wrong with what was sent, such as a name that is taken.
        said = " ".join(error.read(300).decode(errors="replace").split()) \
            if error.code == 400 else ""
        raise Answered(f"{source} answered {error.code} {error.reason}"
                       + (f": {said}" if said else ""), error.code) from error
