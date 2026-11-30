#!/bin/sh
# Prepare the machine an AI agent runs on (a laptop, a VM, a container) to reach Holddown on a
# bastion. Run it as the user the agent runs as:
#
#     deploy/setup-agent.sh [-u USER] [-k KEYDIR] [-o FILE] [-y] BASTION NAME[=COMMAND]...
#
#     deploy/setup-agent.sh bastion.example.net junos=holddown ios iosxe
#
# Each NAME is one proxy on the bastion and becomes one entry in the MCP client configuration.
# NAME alone means the bastion command holddown-NAME; NAME=holddown is the bastion's first
# proxy, the one with no suffix.
#
# It needs only an SSH client. For each NAME it creates a key that the bastion will tie to
# that one proxy, so the key gives no shell there. It records the bastion's host key, writes
# the MCP entries, and prints the commands for the bastion's administrator to run: nothing
# works until they have added the keys with deploy/add-agent.sh.
#
#   -u USER     the bastion account that runs the proxy   (default: holddown)
#   -k KEYDIR   where the agent keys are kept             (default: ~/.ssh)
#   -o FILE     MCP client configuration to write         (default: ./.mcp.json)
#   -y          accept the bastion's host key without asking
#
# Safe to run again: existing keys and an existing FILE are left alone.
set -eu

BASTION_USER=holddown
KEYDIR="$HOME/.ssh"
OUT=.mcp.json
ACCEPT=0
while getopts u:k:o:y opt; do
    case "$opt" in
        u) BASTION_USER=$OPTARG ;;
        k) KEYDIR=$OPTARG ;;
        o) OUT=$OPTARG ;;
        y) ACCEPT=1 ;;
        *) sed -n '2,24p' "$0" >&2; exit 2 ;;
    esac
done
shift $((OPTIND - 1))
[ $# -ge 2 ] || { sed -n '2,24p' "$0" >&2; exit 2; }
BASTION=$1
shift
for tool in ssh ssh-keygen ssh-keyscan; do
    command -v "$tool" >/dev/null || { echo "$tool is required (install an OpenSSH client)" >&2; exit 1; }
done
for spec in "$@"; do
    case "${spec%%=*}" in
        ''|*[!a-z0-9-]*) echo "bad name '${spec%%=*}': use lower-case letters, digits and -" >&2; exit 2 ;;
    esac
    case "$spec" in
        *=holddown|*=holddown-*) ;;
        *=*) echo "bad command in '$spec': it must be holddown or holddown-NAME" >&2; exit 2 ;;
    esac
done

mkdir -p "$KEYDIR"
chmod 700 "$KEYDIR"
KEYDIR=$(cd "$KEYDIR" && pwd)

# The bastion's host key. The MCP client starts ssh with nobody to answer a question, so the
# key has to be known beforehand.
KNOWN="$HOME/.ssh/known_hosts"
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
if ssh-keygen -F "$BASTION" -f "$KNOWN" >/dev/null 2>&1; then
    echo "The host key of $BASTION is already known."
else
    SCAN=$(mktemp)
    trap 'rm -f "$SCAN"' EXIT
    ssh-keyscan -T 10 -t ed25519 "$BASTION" > "$SCAN" 2>/dev/null
    [ -s "$SCAN" ] || { echo "cannot reach $BASTION on the SSH port" >&2; exit 1; }
    echo "Host key offered by $BASTION:"
    ssh-keygen -lf "$SCAN" | sed 's/^/    /'
    echo "Compare it with the bastion's own (there: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)."
    if [ "$ACCEPT" -ne 1 ]; then
        [ -t 0 ] || { echo "not a terminal: run again with -y once you have compared it" >&2; exit 1; }
        printf 'Is it the same? [y/N] '
        read -r answer
        case "$answer" in y|Y|yes) ;; *) echo "host key not accepted; nothing written" >&2; exit 1 ;; esac
    fi
    cat "$SCAN" >> "$KNOWN"
    chmod 600 "$KNOWN"
fi

# One key per proxy. No passphrase: the MCP client has to use it unattended. What it can do is
# limited on the bastion, to the one proxy command.
ENTRIES=
ADMIN=
for spec in "$@"; do
    name=${spec%%=*}
    command=holddown-$name
    case "$spec" in *=*) command=${spec#*=} ;; esac
    key="$KEYDIR/holddown_agent_$name"
    if [ -f "$key" ]; then
        echo "Key for $name exists: $key"
    else
        ssh-keygen -q -t ed25519 -N '' -C "$(id -un)@$(hostname)-$name" -f "$key"
        echo "Created the key for $name: $key"
    fi
    entry=$(printf '    "%s": {\n      "command": "ssh",\n      "args": ["-T", "-i", "%s", "-o", "IdentitiesOnly=yes",\n               "-o", "BatchMode=yes", "%s@%s"]\n    }' \
        "$name" "$key" "$BASTION_USER" "$BASTION")
    ENTRIES="${ENTRIES:+$ENTRIES,
}$entry"
    ADMIN="$ADMIN
    sudo deploy/add-agent.sh $(id -un)-$(hostname)-$name $command '$(cat "$key.pub")'"
done
CONFIG=$(printf '{\n  "mcpServers": {\n%s\n  }\n}' "$ENTRIES")

echo
if [ -e "$OUT" ]; then
    echo "$OUT exists and was left alone. Merge these entries into it:"
    echo "$CONFIG"
else
    echo "$CONFIG" > "$OUT"
    echo "Wrote $OUT. Start the MCP client in this folder, or copy the entries into its own configuration."
fi

cat <<EOF

Now the bastion's administrator adds the keys. On the bastion, from a checkout of Holddown:
$ADMIN

To check a key afterwards (it should print nothing and wait; end it with Ctrl-D):
    ssh -T -i $KEYDIR/holddown_agent_NAME -o IdentitiesOnly=yes $BASTION_USER@$BASTION
EOF
