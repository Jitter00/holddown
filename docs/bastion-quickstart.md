# Quick start: a first network on a bastion

From two empty machines to an agent that reads a router and makes an approved change. The
routers come from NetBox or Nautobot. Why the machines are separate, and what each file and user on the
bastion is for, is in [Reference deployment](deployment.md).

The steps come from a run on 2027-01-01 on two new Ubuntu 24.04 machines, with Holddown 0.65.0,
NetBox 4.7.6 and two vSRX routers (Junos 20.4R3.8). Steps 6 to 9 were run with Nautobot 2.4.47
as well, as far as reading both routers through the proxy. No router of another platform was
part of these runs.

| Machine | What it needs |
|---|---|
| the **bastion**, here `bastion.example.net` | Ubuntu or Debian, a route to the routers, to NetBox or Nautobot and, for the install, to the internet; your own login with `sudo` |
| the **agent's machine** | an SSH client, a route to the bastion, and the agent (here Claude Code). No route to the routers |
| **NetBox or Nautobot** | each router active, with a platform and a primary address ([what it has to hold](inventory.md#start-with-netbox)), and a read-only token |

The network is called `ams` here, the person `alice`, and the routers `r1` (192.0.2.1) and
`r2` (192.0.2.2).

## On the bastion

### 1. Install Holddown

    sudo apt install -y git python3-venv
    git clone https://github.com/Jitter00/holddown ~/holddown
    cd ~/holddown && sudo deploy/install-bastion.sh

It also writes a starter `/etc/holddown/policy.yaml`. The network below has a policy of its
own, so leave that one as it is. "Slack: not set up" is not an error.

### 2. Make yourself an approver

Use a key that is for this only, and give it a passphrase:

    ssh-keygen -t ed25519 -f ~/.ssh/holddown_approver -C "holddown approvals"
    sudo holddown allow-signer alice ~/.ssh/holddown_approver.pub
    sudo usermod -aG holddown-approvers alice

Log out and in again: the group counts from the next login.

### 3. Make the key for the routers

Holddown logs in to the routers as its own user, `holddown`. With the key in this place, the
user's default one, the device list needs no entry for it:

    sudo install -d -o holddown -g holddown -m 700 /home/holddown/.ssh
    sudo -u holddown ssh-keygen -t ed25519 -N '' -C holddown@bastion -f /home/holddown/.ssh/id_ed25519
    sudo cat /home/holddown/.ssh/id_ed25519.pub

### 4. Give the routers that login

On every router, make a user `holddown` with that public key. You do this by hand, since
Holddown refuses changes to logins. On Junos:

    set system login user holddown class super-user
    set system login user holddown authentication ssh-ed25519 "ssh-ed25519 AAAA... holddown@bastion"

For a router that takes a password, see the end of step 6.

### 5. Record the routers' host keys

A router that is reached over NETCONF (Junos, IOS XE, IOS XR, EOS) is refused when the
`holddown` user does not know its host key. NETCONF is usually on port 830:

    for r in 192.0.2.1 192.0.2.2; do
      ssh-keyscan -p 22 $r; ssh-keyscan -p 830 $r
    done | sudo -u holddown tee -a /home/holddown/.ssh/known_hosts
    sudo ssh-keygen -lf /home/holddown/.ssh/known_hosts

Compare the fingerprints with the routers' own. Then try the login, which should print a
NETCONF `<hello`:

    sudo -u holddown ssh -p 830 -s holddown@192.0.2.1 netconf </dev/null

### 6. Make the network from NetBox or Nautobot

`read -s` keeps the token out of the shell's history. From NetBox:

    export NETBOX_URL=https://netbox.example.net
    read -rs NETBOX_TOKEN && export NETBOX_TOKEN
    sudo --preserve-env=NETBOX_URL,NETBOX_TOKEN holddown init --network ams --sot netbox

From Nautobot:

    export NAUTOBOT_URL=https://nautobot.example.net
    read -rs NAUTOBOT_TOKEN && export NAUTOBOT_TOKEN
    sudo --preserve-env=NAUTOBOT_URL,NAUTOBOT_TOKEN holddown init --network ams --sot nautobot

Nautobot's token has to be allowed to view `dcim.platform`, `dcim.devicetype` and
`dcim.manufacturer`, besides
[what the topology needs](impact-analysis.md#the-topology-from-netbox-or-nautobot). Without
them Nautobot gives these back empty, with no error, and `init` leaves every router out with
"it has no platform".

It shows the routers and what it leaves out, and writes `/etc/holddown/networks/ams/` after a
`yes`. To start with some of the devices, add `--only tag=holddown` or `--only site=ams` (on
Nautobot, `site` is the location).

Routers with the key of step 3 need no edit in `devices.json`. For a router that takes a
password, and for SR Linux, which has no login by key here, fill in `username` and add
`password`:

    sudoedit /etc/holddown/networks/ams/devices.json

Leave `password_env` empty: it names a variable of your shell, and a proxy that is started
over SSH does not have those.

### 7. Give the proxy the token

For the same reason the proxy needs the address and the token in a file. For NetBox:

    printf 'NETBOX_URL=%s\nNETBOX_TOKEN=%s\n' "$NETBOX_URL" "$NETBOX_TOKEN" |
      sudo sh -c 'umask 077; cat > /etc/holddown/networks/ams/inventory.env'

For Nautobot:

    printf 'NAUTOBOT_URL=%s\nNAUTOBOT_TOKEN=%s\n' "$NAUTOBOT_URL" "$NAUTOBOT_TOKEN" |
      sudo sh -c 'umask 077; cat > /etc/holddown/networks/ams/inventory.env'

Name the file in the policy, with `sudoedit /etc/holddown/networks/ams/policy.yaml`:

    inventory:
      source: netbox          # or nautobot, as init wrote it
      env_file: /etc/holddown/networks/ams/inventory.env

### 8. Run the installer again

It adds the command `holddown-ams`, and makes the device list and the token readable by the
`holddown` user alone:

    cd ~/holddown && sudo deploy/install-bastion.sh

### 9. Check the proxy

Do this before an agent uses it. Start it from `/`, since the `holddown` user cannot read your
home folder:

    cd / && sudo -u holddown holddown-ams proxy </dev/null
    holddown log -n 10

The log should have `inventory-loaded` and `topology-loaded` with the number of routers you
expect, and `proxy-started` with the MCP servers. The note about `notify` is not an error.

## On the agent's machine

### 10. Install the agent

Sign in to it once, and leave it again. For Claude Code:

    curl -fsSL https://claude.ai/install.sh | bash
    claude

### 11. Make the agent's key

In the folder that the agent will work in:

    mkdir -p ~/work && cd ~/work
    curl -fsSLO https://raw.githubusercontent.com/Jitter00/holddown/main/deploy/setup-agent.sh
    sh setup-agent.sh bastion.example.net ams

Compare the host key it shows with the bastion's own (there:
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). It writes `.mcp.json`, and prints a
`sudo deploy/add-agent.sh` line.

### 12. Let the key in, on the bastion

Run the line that step 11 printed. It looks like this:

    cd ~/holddown
    sudo deploy/add-agent.sh alice-laptop-ams holddown-ams 'ssh-ed25519 AAAA... alice@laptop-ams' alice

### 13. Start the agent

Back on the agent's machine, run `claude` in that folder and accept the `ams` server. `/mcp`
should show it as connected.

## Try it

| Ask the agent to | What should happen |
|---|---|
| show the BGP summary of `r1` | it answers; reads need no approval |
| change the host name of `r1` | it waits for your approval |
| change an interface description on `r2` | committed and confirmed without an approval, by `allow_findings: [description]` in the policy |
| turn off SSH on `r1` | refused (`lockout`), and no approval can allow it |

In the run of 2027-01-01 the host name was changed and changed back; the description and the
refusal were not tried in it.

Approve on the bastion, within 15 minutes of the request:

    holddown pending
    holddown show ID
    holddown approve ID

The agent waits for the answer and goes on by itself. If it has stopped waiting, tell it that
you approved. `holddown log` should then show `approval`, `committed` and `confirmed`.

## When something fails

| What you see | Why, and what to do |
|---|---|
| `Connection closed` in `/mcp` | usually the bastion does not know the agent's key: step 12. `sudo deploy/add-agent.sh -l` lists the keys it knows |
| `init` leaves every router out, "it has no platform" | on Nautobot, usually the token may not view platforms: step 6 |
| `inventory-unavailable` in the log | the line says why. Without a token: step 7, and then step 8, which gives the file to the `holddown` user |
| `upstream-unavailable` in the log | an MCP server did not start, and the line says why. If you started the proxy by hand, start it from `/` |
| a router's host key is not in `known_hosts` | step 5, for the address and port that the message names |
| a router does not answer | it may be at another address than NetBox or Nautobot says. Correct it there and run the `init` of step 6 again |
| an edit of the policy or the device list has no effect | the proxy reads them when it starts: reconnect the server in `/mcp` |

## After this

- **Let the routers take management from the bastion only**, where the network does not see to
  it: [an example filter](deployment.md#management-from-the-bastion-only). Without one or the
  other, an agent can go round Holddown.
- **Approve in Slack:** step 5 of [Bastion install](deployment.md#bastion-install).
- **Be told when a change fails:** [Notifications](notifications.md).
- **Decide what needs an approval:** [Adopting it in steps](deployment.md#adopting-it-in-steps).
- **Upgrade:** `git pull` in `~/holddown`, run the installer again, and reconnect the agents.
