#!/bin/sh
# Install or upgrade Holddown on a bastion host. Run as root from a checkout of this repo:
#
#     sudo deploy/install-bastion.sh
#
# Safe to run again: it upgrades the program and leaves the policy, signers and state alone.
#
# Layout:
#   /opt/holddown/venv            the program (root-owned, so the service user cannot change it)
#   /usr/local/bin/holddown       wrapper that points every user at the shared policy and state
#   /usr/local/bin/holddown-NAME  one per proxy, for agent keys to be tied to: the first policy
#                                 under its adapter's name (holddown-junos), and one for each
#                                 further policy /etc/holddown/NAME.yaml (a proxy guards one
#                                 upstream server). A network in a folder of its own,
#                                 /etc/holddown/networks/NAME, has holddown-NAME
#   /etc/holddown/policy.yaml     policy            (root-owned, world-readable)
#   /etc/holddown/topology.yaml   routers and links (root-owned, world-readable)
#   /etc/holddown/allowed_signers approvers' keys   (root-owned, world-readable)
#   /var/lib/holddown             approvals, audit log, upstream log
#   /etc/holddown/state_url       only with two or more bastions, and made by hand: the
#                                 address of the database they keep their state in, for the
#                                 proxy (owned by holddown, mode 600), and
#                                 state_url_approvers for the approvers (root:holddown-approvers,
#                                 mode 640). See docs/deployment.md, "Two bastions"
#   /etc/holddown/slack_*         the Slack service's signing key and tokens (owned by
#                                 holddown-slack, mode 600)
#   user  holddown                runs the proxy; owns the device credentials
#   user  holddown-slack          runs `holddown slack` (holddown-slack.service); holds the
#                                 Slack key and tokens, and nothing of the proxy's
#   group holddown-approvers      people who may approve; can write approvals and the audit log
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" -eq 0 ] || { echo "run this as root" >&2; exit 1; }
command -v ssh-keygen >/dev/null || { echo "OpenSSH (ssh-keygen) is required" >&2; exit 1; }
python3 -c 'import venv, ensurepip' 2>/dev/null \
    || { echo "python3 with venv is required (Debian/Ubuntu: apt install python3-venv)" >&2; exit 1; }

id holddown >/dev/null 2>&1 || useradd --create-home --shell /bin/sh holddown
groupadd -f holddown-approvers
# The proxy must be able to read the approval files that approvers write.
usermod -aG holddown-approvers holddown

# Program
install -d -m 755 /opt/holddown
[ -x /opt/holddown/venv/bin/python ] || python3 -m venv /opt/holddown/venv
# With the Slack extra: holddown-slack.service needs it, and it is small. With the servers
# a network's policy starts: Holddown's own for IOS and NX-OS need their extras, and the
# NETCONF server is installed here in the version Holddown names, since a bastion has no
# `uvx` to fetch it with. The proxy commands below find them in this folder.
/opt/holddown/venv/bin/pip install --quiet --upgrade "$REPO[slack,ios,nxos,postgres]"
/opt/holddown/venv/bin/pip install --quiet --upgrade "$(/opt/holddown/venv/bin/python -c \
    'from holddown.adapters import iosxe; print(iosxe.NETCONF_MCP)')"
chown -R root:root /opt/holddown

cat > /usr/local/bin/holddown <<'EOF'
#!/bin/sh
# Holddown on the bastion: one policy and one state directory for the proxy and for approvers.
export HOLDDOWN_POLICY=/etc/holddown/policy.yaml HOLDDOWN_STATE=/var/lib/holddown
export HOLDDOWN_STATE_URL_FILE=/etc/holddown/state_url:/etc/holddown/state_url_approvers
PATH=/opt/holddown/venv/bin:$PATH
export PATH
umask 007
exec /opt/holddown/venv/bin/holddown "$@"
EOF
chmod 755 /usr/local/bin/holddown

# Policy and signers: readable by everyone, changed only by root
install -d -m 755 /etc/holddown
if [ ! -e /etc/holddown/policy.yaml ]; then
    /usr/local/bin/holddown init >/dev/null
    chmod 644 /etc/holddown/policy.yaml /etc/holddown/topology.yaml
    NEW_POLICY=1
fi
[ -e /etc/holddown/allowed_signers ] || install -m 644 /dev/null /etc/holddown/allowed_signers

# A proxy guards the servers of one policy. Each further policy, /etc/holddown/NAME.yaml, gets its
# own command, holddown-NAME, for an agent key to be tied to. Signers and state are shared, so
# approvers see every request with plain `holddown pending`.
# A policy is a file with an `upstream:` or `upstreams:` section; topology.yaml and the like are not.
is_policy() { grep -qs '^upstreams\{0,1\}:' "$1"; }
# The proxies besides the first policy's, one a line: the NAME of its command, and its policy.
proxies() {
    for file in /etc/holddown/*.yaml /etc/holddown/networks/*/policy.yaml; do
        is_policy "$file" || continue
        name=$(basename "$file" .yaml)
        case "$file" in
        /etc/holddown/networks/*)
            network=$(basename "$(dirname "$file")")
            case "$network" in
            -*|*[!a-z0-9-]*)
                echo "skipped, the name of a network has small letters, digits and -: $file" >&2
                continue ;;
            esac
            name=$network ;;
        *)
            case "$name" in policy|*[!a-z0-9-]*) continue ;; esac ;;
        esac
        echo "$name $file"
    done
}
PROXIES=$(proxies)
# The first policy's proxy also answers to a name, that of its adapter (holddown-junos, say),
# so that every proxy is asked for the same way from an agent machine.
first=$(sed -n 's/^ *adapter: *\([a-z0-9-]*\).*/\1/p' /etc/holddown/policy.yaml | head -n 1)
first=${first:-junos}
# Two proxies cannot have one command: an agent key tied to it would start the wrong one.
TWICE=$({ [ -e "/etc/holddown/$first.yaml" ] || echo "$first"
          echo sweep-all
          printf '%s\n' "$PROXIES" | cut -d' ' -f1; } | sort | uniq -d)
if [ -n "$TWICE" ]; then
    echo "Two proxies would have the same command, or one of Holddown's own. Rename a network or a policy file:" >&2
    for name in $TWICE; do
        echo "  holddown-$name" >&2
        printf '%s\n' "$PROXIES" | sed -n "s/^$name /    /p" >&2
        if [ "$name" = "$first" ]; then echo "    /etc/holddown/policy.yaml (its adapter)" >&2; fi
    done
    exit 1
fi
# `sudo holddown init --network NAME` writes files that only root can read. The policies are
# for everyone to read; the logins and the inventory's token for the proxy's user alone.
if [ -d /etc/holddown/networks ]; then
    find /etc/holddown/networks -type d -exec chmod 755 {} +
    find /etc/holddown/networks -type f \( -name '*.yaml' -o -name allowed_signers \) \
        -exec chmod 644 {} +
fi
for secret in /etc/holddown/devices*.json /etc/holddown/inventory.env \
              /etc/holddown/networks/*/devices*.json /etc/holddown/networks/*/inventory.env; do
    [ -f "$secret" ] || continue
    chown holddown: "$secret"
    chmod 600 "$secret"
done
EXTRA=
while read -r name extra; do
    [ -n "$name" ] || continue
    cat > "/usr/local/bin/holddown-$name" <<EOF
#!/bin/sh
# Holddown on the bastion, for the upstream server in $extra.
export HOLDDOWN_POLICY=$extra HOLDDOWN_STATE=/var/lib/holddown
export HOLDDOWN_STATE_URL_FILE=/etc/holddown/state_url:/etc/holddown/state_url_approvers
PATH=/opt/holddown/venv/bin:\$PATH
export PATH
umask 007
exec /opt/holddown/venv/bin/holddown "\$@"
EOF
    chmod 755 "/usr/local/bin/holddown-$name"
    EXTRA="$EXTRA holddown-$name"
done <<LIST
$PROXIES
LIST
if [ ! -e "/etc/holddown/$first.yaml" ]; then
    ln -sf holddown "/usr/local/bin/holddown-$first"
    EXTRA=" holddown-$first$EXTRA"
fi
# A command left from a policy that is no longer there would start a proxy on nothing.
REMOVED=
for old in /usr/local/bin/holddown-*; do
    name=${old#/usr/local/bin/holddown-}
    printf '%s\n' "$PROXIES" | grep -q "^$name " && continue
    [ "$name" = "$first" ] && continue
    if [ -L "$old" ] || grep -qs '^# Holddown on the bastion, for the upstream server in ' "$old"; then
        rm -f "$old"
        REMOVED="$REMOVED holddown-$name"
    fi
done

# State: the proxy owns it; approvers may write approvals and append to the audit log
install -d -o holddown -g holddown-approvers -m 2770 /var/lib/holddown /var/lib/holddown/approvals
# Unconfirmed commits: approvers may read them (`holddown pending`), only the proxy writes.
install -d -o holddown -g holddown-approvers -m 2750 /var/lib/holddown/pending
# Sticky: an approver can add files to the state directory, not rename or remove the
# proxy's (the audit log, the list of unconfirmed commits).
chmod +t /var/lib/holddown
[ -e /var/lib/holddown/audit.jsonl ] \
    || install -o holddown -g holddown-approvers -m 660 /dev/null /var/lib/holddown/audit.jsonl

# Sweep: once a minute, look at the routers whose unconfirmed commits have outlived their
# timers. A proxy does that at an agent's next call; this does it when no agent is connected.
cat > /usr/local/bin/holddown-sweep-all <<'EOF'
#!/bin/sh
# Run by holddown-sweep.timer as the holddown user: one sweep per policy.
PATH=/opt/holddown/venv/bin:$PATH
export PATH
umask 007
status=0
for policy in /etc/holddown/*.yaml /etc/holddown/networks/*/policy.yaml; do
    grep -qs '^upstreams\{0,1\}:' "$policy" || continue     # topology.yaml and the like
    HOLDDOWN_POLICY=$policy HOLDDOWN_STATE=/var/lib/holddown \
        HOLDDOWN_STATE_URL_FILE=/etc/holddown/state_url:/etc/holddown/state_url_approvers \
        /opt/holddown/venv/bin/holddown sweep || status=1
done
exit $status
EOF
chmod 755 /usr/local/bin/holddown-sweep-all
SWEEP="not scheduled: run /usr/local/bin/holddown-sweep-all once a minute as holddown (cron)"
if [ -d /run/systemd/system ]; then
    cat > /etc/systemd/system/holddown-sweep.service <<'EOF'
[Unit]
Description=Holddown: look at routers whose unconfirmed commits outlived their timers

[Service]
Type=oneshot
User=holddown
ExecStart=/usr/local/bin/holddown-sweep-all
EOF
    cat > /etc/systemd/system/holddown-sweep.timer <<'EOF'
[Unit]
Description=Holddown: sweep once a minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    if systemctl enable --quiet --now holddown-sweep.timer; then
        SWEEP="holddown-sweep.timer, once a minute (systemctl list-timers holddown-sweep.timer)"
    fi
fi

# Approvals in Slack: `holddown slack` as a service of its own. Its user is not the proxy's:
# whoever can read its signing key or its tokens can approve as any listed approver, and
# whoever is the proxy's user holds the routers' credentials. Neither gets the other's.
id holddown-slack >/dev/null 2>&1 \
    || useradd --system --no-create-home --shell /usr/sbin/nologin holddown-slack
# It writes the answers and appends to the audit log, as approvers do.
usermod -aG holddown-approvers holddown-slack
SLACK_KEY=/etc/holddown/slack_approver_key
if [ ! -e "$SLACK_KEY" ]; then
    ssh-keygen -q -t ed25519 -N "" -C holddown-slack -f "$SLACK_KEY"
    chown holddown-slack: "$SLACK_KEY"
    chmod 600 "$SLACK_KEY"
    chmod 644 "$SLACK_KEY.pub"
fi
# The service signs as `slack` unless the policy's approvals.slack.signer says otherwise.
SLACK_SIGNER=$(HOLDDOWN_POLICY=/etc/holddown/policy.yaml /opt/holddown/venv/bin/python -c \
    'from holddown import policy; s = policy.load().slack; print(s.signer if s else "slack")' \
    2>/dev/null) || SLACK_SIGNER=slack
# Written here rather than with `holddown allow-signer`, which needs a policy that loads.
if ! grep -q "$(cut -d' ' -f2 "$SLACK_KEY.pub")" /etc/holddown/allowed_signers; then
    /opt/holddown/venv/bin/python -c \
        'import sys; from holddown import signing; print(signing.signer_line(sys.argv[1], open(sys.argv[2]).read()), end="")' \
        "$SLACK_SIGNER" "$SLACK_KEY.pub" >> /etc/holddown/allowed_signers
fi
for token in slack_bot_token slack_app_token; do
    [ -e "/etc/holddown/$token" ] \
        || install -o holddown-slack -g holddown-slack -m 600 /dev/null "/etc/holddown/$token"
done
SLACK="not set up: the policy has no approvals: slack: section (docs/slack.md)"
if [ -d /run/systemd/system ]; then
    cat > /etc/systemd/system/holddown-slack.service <<'EOF'
[Unit]
Description=Holddown: approval requests in Slack
Wants=network-online.target
After=network-online.target

[Service]
User=holddown-slack
Group=holddown-slack
SupplementaryGroups=holddown-approvers
Environment=HOLDDOWN_POLICY=/etc/holddown/policy.yaml HOLDDOWN_STATE=/var/lib/holddown
Environment=HOLDDOWN_STATE_URL_FILE=/etc/holddown/state_url:/etc/holddown/state_url_approvers
UMask=0007
ExecStart=/opt/holddown/venv/bin/holddown slack
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/holddown
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    if ! grep -qE '^ +slack:' /etc/holddown/policy.yaml; then
        :
    elif systemctl is-enabled --quiet holddown-slack.service; then
        systemctl restart holddown-slack.service    # the upgraded program
        SLACK="holddown-slack.service, restarted (journalctl -u holddown-slack)"
    else
        # Enabled only once the setup passes; the check posts one test message.
        SLACK_CHECK=$(runuser -u holddown-slack -- env HOLDDOWN_POLICY=/etc/holddown/policy.yaml \
            HOLDDOWN_STATE=/var/lib/holddown HOLDDOWN_STATE_URL_FILE=/etc/holddown/state_url:/etc/holddown/state_url_approvers \
            /opt/holddown/venv/bin/holddown slack --check 2>&1) \
            && systemctl enable --quiet --now holddown-slack.service \
            && SLACK="holddown-slack.service, started (journalctl -u holddown-slack)" \
            || SLACK="not started, the check failed:
$(printf '%s\n' "$SLACK_CHECK" | grep FAIL)
  Fix it, then run this script again (docs/deployment.md, 'Slack on the bastion')."
    fi
fi

echo "Holddown $(/opt/holddown/venv/bin/pip show holddown | sed -n 's/^Version: //p') installed."
if [ "${NEW_POLICY:-0}" = 1 ]; then
    echo "Wrote a starter /etc/holddown/policy.yaml and topology.yaml: set the upstream command, and the routers and links in the topology."
fi
echo "Proxy commands for agent keys:$EXTRA"
if [ -n "$REMOVED" ]; then
    echo "Removed, their policies are gone:$REMOVED (agent keys tied to them: deploy/add-agent.sh -l)"
fi
echo "Sweep: $SWEEP"
echo "Slack: $SLACK"
# A policy the upgraded program does not load stops its proxy and the sweep: say so.
for policy in /etc/holddown/*.yaml /etc/holddown/networks/*/policy.yaml; do
    is_policy "$policy" || continue
    why=$(HOLDDOWN_POLICY=$policy /opt/holddown/venv/bin/python -c \
        'from holddown import policy; policy.load()' 2>&1) \
        || echo "Does not load, so its proxy and the sweep fail: $policy: $(printf '%s\n' "$why" | tail -n 1)"
done
echo "Next steps are in docs/bastion-quickstart.md, and the details in docs/deployment.md."
