"""`holddown init --network NAME`: read the routers from NetBox or Nautobot, or without them from
the network's own devices.json, show what each router is and which files follow from it, and
write them after a yes: one policy for the network, whatever servers it needs. Run again, it
shows and applies what changed. What Holddown makes of what the inventory says is in
discover.py.
"""
import asyncio
import dataclasses
import json
import os
import sys
from pathlib import Path

import yaml

from . import adapters, cli
from . import discover as di
from . import inventory as inv
from . import policy as pol


def current(network):
    """The network's Policy, or None where it is new."""
    path = pol.network_path(network)
    if not path.exists():
        return None
    policy = pol.load(path)
    if not policy.upstreams:
        raise SystemExit(
            f"holddown: {path} is for one MCP server (`upstream`), and `init` fills a policy "
            f"with `upstreams`. List every router of the network in {own_list(network)}, move "
            f"that policy to another folder, and run this again: it writes a new one. What you "
            f"changed in the old one is for you to copy")
    return policy


def own_list(network):
    """The device list in which a person names the routers of a network without an inventory."""
    return pol.network_path(network).parent / "devices.json"


def missing(network):
    """What to do where nothing says which routers a network has."""
    return (f"holddown: which routers does {network} have? List them in {own_list(network)}, "
            f"each with its\nplatform ({', '.join(di.SERVER)}), and run this again:\n"
            f'    {{"r1": {{"host": "192.0.2.1", "platform": "iosxe", "username": "", '
            f'"password_env": ""}}}}\n'
            f"Or have them read from NetBox or Nautobot: --sot netbox, or --sot nautobot")


def scope(words):
    """The policy's `only` from the --only words: site=ams, tag=a,b."""
    only = {}
    for word in words or ():
        what, _, names = word.partition("=")
        only.setdefault(what, []).extend(name for name in names.split(",") if name)
    return {what: names[0] if len(names) == 1 else names for what, names in only.items()}


def section(sot, only, platforms):
    """The `inventory` section of a new policy, for the source that --sot names."""
    unset = [name for name in (f"{sot.upper()}_URL", f"{sot.upper()}_TOKEN")
             if not os.environ.get(name)]
    if unset:
        raise SystemExit(f"holddown: --sot {sot} needs {' and '.join(unset)} in the environment")
    return {"source": sot,
            **({"only": only} if only else {}), **({"platforms": platforms} if platforms else {})}


def read(settings):
    """The devices of the inventory."""
    inventory = inv.load({key: value for key, value in settings.items() if key != "command"})
    try:
        return asyncio.run(inventory.source.devices(None, inventory.settings,
                                                    inventory.environment()))
    except Exception as error:      # noqa: BLE001  the source's own words, whatever it was
        raise SystemExit(f"holddown: {settings['source']} could not be read: "
                         f"{type(error).__name__}: {error}") from None


def device_list(settings):
    """The file that a server of the policy reads its routers from, or None where the policy
    does not say it in a way that is certain."""
    args = [str(arg) for arg in settings.get("args") or ()]
    named = [after for before, after in zip(args, args[1:], strict=False) if before == "-f"]
    if len(named) != 1:
        return None
    file = Path(named[0]).expanduser()
    return file if file.is_absolute() else None


def listed_in(file):
    if not file.exists():
        return {}
    try:
        listed = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(f"holddown: {file} cannot be read, and nothing was written: "
                         f"{error}") from None
    if not isinstance(listed, dict) or not all(isinstance(its, dict) for its in listed.values()):
        raise SystemExit(f"holddown: {file} is not a list of routers, and nothing was written")
    return listed


def from_list(network, known):
    """The devices that the network's own list names. One without a platform there keeps the
    one that the policy gives it."""
    return [di.Device(name, "active", tuple(filter(None, [
                          its.get("platform") or name in known and known[name].platform.name])),
                      "", str(its.get("host") or its.get("ip") or ""))
            for name, its in listed_in(own_list(network)).items()]


def replace(path, text, mode):
    """Write a file whole or not at all. One that is there keeps its owner and its mode."""
    path = path.resolve()
    old = path.stat() if path.exists() else None
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w",
                  encoding="utf-8") as stream:
            stream.write(text)
        if old and (old.st_uid, old.st_gid) != (os.geteuid(), os.getegid()):
            os.chown(temp, old.st_uid, old.st_gid)
        os.chmod(temp, old.st_mode & 0o777 if old else mode)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def table(rows):
    widths = [max(len(row[at]) for row in rows) for at in range(len(rows[0]))]
    for row in rows:
        print("  " + "  ".join(cli._shown(word).ljust(width) for word, width
                               in zip(row, widths, strict=True)).rstrip())


def _junos(given, known, policy):
    """The server for Junos routers: the one the network has for them already, else what the
    command line names, else multivendor-netconf-mcp."""
    there = sorted({a.server.name for a in known.values() if a.platform.name == "junos"})
    if given and there and given not in there:
        raise SystemExit(f"holddown: the network's Junos routers are behind {there[0]}: change "
                         f"`devices` in its policy to move them to {given}")
    if given or there:
        return given or there[0]
    return di.JUNOS_SERVER if policy and di.JUNOS_SERVER in policy.upstreams \
        else di.SERVER["junos"]


def fill(network, only=(), platforms=(), junos="", yes=False, sot=""):
    """Make or update a network from the source `sot`, or the one that its policy names;
    without either, from its own device list. `junos` is the server for Junos routers where
    the command line names one."""
    policy, path, own_file = current(network), pol.network_path(network), own_list(network)
    folder = path.parent
    kept = policy.raw.get("inventory") if policy else None
    if sot and kept and kept.get("source") != sot:
        raise SystemExit(f"holddown: {network} is read from {kept.get('source')}, as its policy "
                         f"says: use another network for {sot}")
    if sot and policy and not kept:
        raise SystemExit(f"holddown: {network} has a policy that is not from {sot}: use a new "
                         f"network for it")
    by_hand = not (sot or kept)
    if by_hand and not own_file.exists():
        raise SystemExit(missing(network))
    if by_hand and only:
        raise SystemExit("holddown: --only is for --sot; this network's routers are those in "
                         "its devices.json")
    only, given = scope(only), di.overrides(platforms)
    if kept and only and only != (kept.get("only") or {}):
        raise SystemExit(f"holddown: {network} has a policy already, which says what is read: "
                         f"change `only` in its `inventory` section, and run this without --only")
    settings = None if by_hand else kept or section(sot, only, given)
    own = {**di.overrides((settings or {}).get("platforms")), **given}
    known = dict(policy.platforms) if policy else {}
    junos = _junos(junos, known, policy)

    devices = from_list(network, known) if by_hand else read(settings)
    said_by = "device list" if by_hand else "inventory"
    routers, left_out = di.found(devices, own, junos)
    routers = [dataclasses.replace(r, server=known[r.name].server.name)
               if r.platform == "junos" and r.name in known
               and known[r.name].platform.name == "junos" else r for r in routers]
    names = {device.name for device in devices}
    gone = sorted(name for name in known if name not in names)

    print(f"{network}: {len(devices)} devices read from "
          f"{own_file if by_hand else settings['source']}")
    if routers:
        print()
        table([("ROUTER", "ADDRESS", "PLATFORM", "MCP SERVER", "BECAUSE OF", ""),
               *((r.name, r.address, r.platform, r.server, r.why,
                  "" if r.name not in known else "known"
                  if known[r.name].platform.name == r.platform else
                  f"was {known[r.name].platform.name}") for r in routers)])
    if left_out:
        print("\nLeft out:")
        table([(name or "(no name)", (reason.replace("primary address", "`host`")
                                      if by_hand else reason)
                + ("; it stays in the policy as it is" if name in known else ""))
               for name, reason in left_out])
        if any("platform" in reason for _, reason in left_out):
            print("  Say what a platform is with --platform NAME=PLATFORM, for example "
                  "--platform cat9k=iosxe")
    if gone:
        print(f"\nIn the policy and not in the {said_by}, left as they are: {', '.join(gone)}")
    if not routers:
        raise SystemExit("holddown: no router to add, and nothing was written")

    # The policy: a server for each router, and each router's platform.
    needed = [name for name in adapters.SERVERS if name in {r.server for r in routers}]
    files = {name: folder / ("devices.junos.json" if name == di.JUNOS_SERVER
                             else own_file.name) for name in needed}
    notes, refused = [], []
    if policy is None:
        text = cli.network_text(
            [cli.server_lines(name, files[name]) for name in needed],
            [di.device_line(r.name, di.listing(r)) for r in routers], settings)
        what = f"{len(routers)} router{'s' * (len(routers) > 1)}"
    else:
        text = before = path.read_text(encoding="utf-8")
        servers = {name: yaml.safe_load(cli.server_lines(name, files[name]))[name]
                for name in needed if name not in policy.upstreams}
        listed = policy.raw["devices"] or {}
        # One that shares its platform with a server that is new here has to name its own.
        new = {r.name: di.listing(r) for r in routers if r.name not in known
               or (known[r.name].server.name, known[r.name].platform.name)
               != (r.server, r.platform)
               or servers and r.server == di.JUNOS_SERVER and listed.get(r.name) != di.listing(r)}
        for name in needed:
            if name in policy.upstreams:
                files[name] = device_list(policy.upstreams[name])
                if files[name] is None:
                    notes.append(f"the policy does not name the device list of {name} with -f "
                                 f"and a full path: look at that list yourself")
        edits = [("upstreams", di.with_upstreams(text, servers, lambda name, indent:
                                                 cli.server_lines(name, files[name], indent)))
                 ] if servers else []
        if new:
            edits.append(("devices", di.with_devices(edits[0][1].text or text if edits else text,
                                                     new)))
        refused = edits if any(edited.problem for _, edited in edits) else []
        if edits and not refused:
            text = edits[-1][1].text
        added = len([name for name in new if name not in known])
        what = "; ".join(filter(None, [
            f"{added} added" if added else "", f"{len(new) - added} changed"
            if len(new) > added else "", f"starts {', '.join(servers)} too" if servers else ""]))
        if text == before:
            text = ""

    # The device lists: one for all the servers that can share it.
    lists, logins = {}, []
    for file in dict.fromkeys(file for file in files.values() if file):
        mine = [r for r in routers if files[r.server] == file]
        was = listed_in(file)
        start = {name: dict(its) for name, its in was.items()}
        if by_hand and file != own_file:        # a server with a list elsewhere gets the login
            theirs = listed_in(own_file)
            start.update({r.name: dict(theirs[r.name]) for r in mine
                          if r.name not in was and r.server != di.JUNOS_SERVER})
        merged, changed = di.merge(start, mine)
        if merged != was:
            more = len(set(merged) - set(was))
            lists[file] = (json.dumps(merged, indent=2) + "\n", "; ".join(
                [f"{more} added"] * bool(more) + changed))
        for server in dict.fromkeys(r.server for r in mine):
            logins.append((file, server, *di.logins(
                {r.name: merged[r.name] for r in mine if r.server == server}, server)))
    for file, server, waiting, _ in logins:
        if waiting:
            notes.append(f"{file}: {', '.join(waiting)} cannot be logged in to yet: "
                         f"{di.login_help(server)}")
    by_key = sorted(name for *_, keyed in logins for name in keyed)
    if by_key:
        notes.append(f"{', '.join(by_key)} will be logged in to with your SSH key. For a "
                     f"password, fill in `username` in the device list, and in `password_env` "
                     f"the name of the environment variable that holds it")

    if refused:
        why = next(edited.problem for _, edited in refused if edited.problem)
        print(f"\n{path} was not edited: {why}. Add or change there:")
        for name, wanted in (("upstreams", servers), ("devices", new)):
            if wanted:
                print(f"{name}:")
                print("\n".join(cli.server_lines(one, files[one]) if name == "upstreams"
                                else di.device_line(one, wanted[one]) for one in wanted))
    if kept and any(name not in di.overrides(settings.get("platforms")) for name in given):
        notes.append(f"to have --platform known the next time, add this to the `inventory` "
                     f"section: platforms: {json.dumps(own)}")
    writes = [(file, its, 0o600, said) for file, (its, said) in lists.items()]
    if text:
        writes.append((path, text, 0o644, what))
    if not writes:
        print("\nNothing to write" + ("." if refused else ": the files say this already."))
    else:
        print("\nTo write:")
        table([(str(file), said) for file, _, _, said in writes])
        if not yes:
            if not sys.stdin.isatty():
                raise SystemExit("holddown: nothing was written. Run this at a terminal, or "
                                 "with --yes")
            if input("type 'yes' to write these: ").strip().lower() != "yes":
                raise SystemExit("holddown: nothing was written")
        folder.mkdir(parents=True, exist_ok=True)
        topology = folder / "topology.yaml"
        if not topology.exists():
            replace(topology, cli.topology_text([r.name for r in routers] if by_hand else ()),
                    0o644)
            if by_hand:
                notes.append(f"{topology}: fill in the sites, addresses and links")
        if text:
            pol.load(path, text)            # it has to load before anything is replaced
        # The device lists first: a router in the policy alone would only give errors.
        for file, its, mode, _ in writes:
            replace(file, its, mode)
        print("written")
    if policy is None and settings and not settings.get("env_file"):
        name = settings["source"].upper()
        notes.append(
            f"the proxy reads {name}_URL and {name}_TOKEN too, and on a bastion it is not "
            f"started from your shell: put both in {folder / 'inventory.env'}, as NAME=value "
            f"lines, and name that file as `env_file` in the policy's `inventory` section"
            if pol.on_bastion() else
            f"the proxy reads {name}_URL and {name}_TOKEN from its environment too: "
            f"start your MCP client where they are set")
    if notes:
        print("\nStill to do:")
        for note in notes:
            print(f"- {note}")
    if policy is None and pol.on_bastion():
        print(f"\n{cli.bastion_steps(network)}")
    elif policy is None:
        print("\nRegister the proxy with your MCP client, for example:")
        print(f"  {cli.register_line(network)}")
    elif text:
        print("\nAn agent session that is running keeps the old files: start it again.")
