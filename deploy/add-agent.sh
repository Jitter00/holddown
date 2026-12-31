#!/bin/sh
# Let an agent machine's key start one Holddown proxy on this bastion, and nothing else.
# Run as root on the bastion:
#
#     sudo deploy/add-agent.sh LABEL COMMAND KEY [USER]   add a key
#     sudo deploy/add-agent.sh -r LABEL               remove the key with that label
#     sudo deploy/add-agent.sh -l                     list the keys and what each may start
#
#   LABEL     who and what the key is, for the list (for example alice-laptop-iosxe)
#   COMMAND   the proxy it may start: holddown, or holddown-NAME for a further policy or network
#   KEY       the public key, as text or as the path of a .pub file
#   USER      whose agent it is. Written to the audit log and to approval requests, and the
#             person a policy with four_eyes keeps from approving them. Use the name that
#             person signs approvals with, if they are an approver.
#
# deploy/setup-agent.sh, run on the agent machine, prints the add commands to use.
#
# The key goes into the proxy user's authorized_keys with `restrict` and a forced command, so
# it gives no shell, no forwarding and no other command, whatever the agent machine asks for.
# A key can start one proxy only: use one key per proxy.
set -eu

PROXY_USER=${HOLDDOWN_USER:-holddown}
usage() { sed -n '2,16p' "$0" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run this as root" >&2; exit 1; }
id "$PROXY_USER" >/dev/null 2>&1 || { echo "no user $PROXY_USER: run deploy/install-bastion.sh first" >&2; exit 1; }
HOME_DIR=$(getent passwd "$PROXY_USER" | cut -d: -f6)
FILE="$HOME_DIR/.ssh/authorized_keys"
install -d -o "$PROXY_USER" -g "$PROXY_USER" -m 700 "$HOME_DIR/.ssh"
[ -e "$FILE" ] || install -o "$PROXY_USER" -g "$PROXY_USER" -m 600 /dev/null "$FILE"

label_ok() {
    case "$1" in ''|*[!A-Za-z0-9._@-]*) echo "bad label '$1': use letters, digits and . _ @ -" >&2; exit 2 ;; esac
}

case "${1:-}" in
-l)
    # command, key type, label
    sed -n 's/^restrict,command="\([^"]*\)" \([^ ]*\) [^ ]* \(.*\)$/\3\t\1\t\2/p' "$FILE" | sort
    exit 0 ;;
-r)
    [ $# -eq 2 ] || usage
    label_ok "$2"
    TMP=$(mktemp)
    trap 'rm -f "$TMP"' EXIT
    awk -v label="$2" '$NF != label' "$FILE" > "$TMP"
    if cmp -s "$TMP" "$FILE"; then
        echo "no key labelled $2" >&2
        exit 1
    fi
    install -o "$PROXY_USER" -g "$PROXY_USER" -m 600 "$TMP" "$FILE"
    echo "Removed $2."
    exit 0 ;;
esac

[ $# -eq 3 ] || [ $# -eq 4 ] || usage
LABEL=$1 COMMAND=$2 KEY=$3 WHO=${4:-}
label_ok "$LABEL"
case "$WHO" in *[!A-Za-z0-9._@-]*|[!A-Za-z0-9]*) echo "bad USER '$WHO': use letters, digits and . _ @ -" >&2; exit 2 ;; esac
case "$COMMAND" in
    holddown) ;;
    holddown-*) case "${COMMAND#holddown-}" in ''|*[!a-z0-9-]*) usage ;; esac ;;
    *) echo "COMMAND must be holddown or holddown-NAME" >&2; exit 2 ;;
esac
[ -x "/usr/local/bin/$COMMAND" ] || {
    echo "/usr/local/bin/$COMMAND does not exist. Write its policy as /etc/holddown/${COMMAND#holddown-}.yaml, or as policy.yaml in /etc/holddown/networks/${COMMAND#holddown-}, and run deploy/install-bastion.sh." >&2
    exit 1
}

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
if [ -f "$KEY" ]; then cat "$KEY" > "$TMP"; else printf '%s\n' "$KEY" > "$TMP"; fi
[ "$(grep -c . "$TMP")" -eq 1 ] || { echo "KEY must be one public key" >&2; exit 2; }
# Only the key itself is kept: anything before the type (options) or after the key (the
# comment) comes from the agent machine and is dropped.
read -r TYPE BLOB _ < "$TMP"
case "$TYPE" in
    ssh-ed25519|ssh-rsa|ecdsa-sha2-*|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-*) ;;
    *) echo "KEY must start with the key type, with no options before it" >&2; exit 2 ;;
esac
printf '%s %s\n' "$TYPE" "$BLOB" > "$TMP"
ssh-keygen -lf "$TMP" >/dev/null 2>&1 || { echo "KEY is not a valid public key" >&2; exit 2; }

if grep -qF " $BLOB" "$FILE"; then
    echo "This key is already in $FILE (a key can start one proxy only):" >&2
    grep -F " $BLOB" "$FILE" | sed 's/^restrict,command="\([^"]*\)".* \([^ ]*\)$/    \2 -> \1/' >&2
    exit 1
fi
if awk -v label="$LABEL" '$NF == label { found = 1 } END { exit !found }' "$FILE"; then
    echo "a key labelled $LABEL exists; remove it first (-r) or use another label" >&2
    exit 1
fi

printf 'restrict,command="/usr/local/bin/%s proxy%s" %s %s %s\n' "$COMMAND" "${WHO:+ --user $WHO}" "$TYPE" "$BLOB" "$LABEL" >> "$FILE"
echo "$LABEL may now start '$COMMAND proxy${WHO:+ --user $WHO}' as $PROXY_USER, and nothing else."
if [ -n "$WHO" ]; then
    SIGNERS=/etc/holddown/allowed_signers
    if [ -f "$SIGNERS" ] && awk -v who="$WHO" 'tolower($1) == tolower(who) { found = 1 } END { exit !found }' "$SIGNERS"; then
        echo "$WHO is also an approver: under four_eyes they cannot approve this agent's requests."
    else
        echo "No approver is named $WHO. If this person approves under another name, the four_eyes"
        echo "rule will not see that it is the same person: use one name in both places."
    fi
else
    echo "No USER given: the audit log will not say whose agent this is, and a policy with"
    echo "four_eyes will refuse to start for this key."
fi
ssh-keygen -lf "$TMP" | sed 's/^/    /'
