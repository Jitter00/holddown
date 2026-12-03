"""Signed approvals: a human signs one approval request with their SSH key.

Uses OpenSSH signatures (`ssh-keygen -Y sign` / `-Y verify`, OpenSSH 8.2 or later). The
proxy checks the signature against an allowed_signers file, so writing an approval file by
hand is not enough to approve a change.
"""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

NAMESPACE = "holddown-approval"


def message(digest, nonce, decision, router, diff, alone=""):
    """The exact bytes that are signed. The nonce ties a signature to one request.

    `alone` is the reason the signer gave for approving their own request (break-glass).
    It is signed too, so nobody can add it to, or take it off, somebody's approval.
    """
    body = {"v": 1, "hash": digest, "nonce": nonce, "decision": decision, "router": router,
            "diff_sha256": hashlib.sha256(diff.encode()).hexdigest()}
    if alone:
        body["alone"] = alone
    return json.dumps(body, sort_keys=True).encode()


def sign(key, msg):
    """Sign msg with an SSH key. `key` may be a private key or a .pub whose key is in ssh-agent."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "approval"
        path.write_bytes(msg)
        run = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", NAMESPACE,
                              str(path)], capture_output=True, text=True)
        sig = Path(f"{path}.sig")
        if run.returncode != 0 or not sig.exists():
            # ssh-keygen says "Signing file ..." on stderr also when all is well.
            raise SystemExit(f"could not sign with {key}\n{run.stderr.strip()}".rstrip())
        return sig.read_text()


def verify(allowed_signers, msg, signature):
    """Name of the allowed signer whose signature over msg this is, or None."""
    if not signature or not Path(allowed_signers).is_file():
        return None
    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / "sig"
        sig.write_text(signature)
        found = subprocess.run(
            ["ssh-keygen", "-Y", "find-principals", "-s", str(sig), "-f", str(allowed_signers)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True)
        if found.returncode != 0:
            return None
        for principal in found.stdout.splitlines():
            principal = principal.strip()
            if not principal:
                continue
            checked = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", principal,
                 "-n", NAMESPACE, "-s", str(sig)], input=msg, capture_output=True)
            if checked.returncode == 0:
                return principal
    return None


def signer_line(name, public_key):
    """An allowed_signers line that lets this key sign Holddown approvals only."""
    parts = public_key.split()
    if len(parts) < 2:
        raise SystemExit("that does not look like an SSH public key")
    return f'{name} namespaces="{NAMESPACE}" {parts[0]} {parts[1]}\n'
