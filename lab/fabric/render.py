#!/usr/bin/env python3
"""Build the fabric lab's files from NetBox: each router's startup configuration, the
containerlab topology, the device list and the topology file.

    uv run python lab/fabric/render.py --settings ~/.config/holddown/inventory.env

The settings file holds NETBOX_URL and NETBOX_TOKEN, one `NAME=value` a line; without
`--settings` both are taken from the environment. A read-only token is enough, if it may
view devices, interfaces and IP addresses. Where NetBox is reached from another machine
only, `--dump design.json` there and `--design design.json` here do the two halves, and
the first needs nothing but Python. NetBox holds
the design (`netbox_load.py` puts it there); nothing about a router is decided here that
NetBox does not say, besides the rules below.

The rules
- A link whose two ends have the same AS is inside the fabric: OSPF area 0,
  point-to-point. The loopback is in OSPF too, passive.
- Two routers of one AS have an iBGP session between their loopbacks where one of them is
  a route reflector (`bgp.route_reflector` in its config context) and the other is not.
- A link whose ends differ in AS carries an eBGP session between its two addresses. The
  group is PEER towards or on a router with the role `peer`, else TRANSIT on our side and
  CUSTOMER on the transit's.
- A router originates the prefixes of `bgp.originate` from blackhole static routes. Into
  iBGP go its own prefixes and what it learned by BGP; to an eBGP neighbour only its own.
  An edge sets itself as next hop towards the fabric, and the local preference of
  `bgp.local_preference` on what a group's neighbours send.
"""
import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
TENANT = "holddown-fabric"
IMAGE, KIND, TYPE = "ghcr.io/nokia/srlinux:26.7.2", "nokia_srlinux", "ixr-d2l"
LOGIN = {"username": "admin", "password": "NokiaSrl1!"}     # the image's public default
NI = "set / network-instance default"


def _natural(name):
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]


def _ip(address):
    return str(ipaddress.ip_interface(address).ip)


# --- the design, as plain data ----------------------------------------------------------
#
#   {"devices": {name: {"role", "site", "env", "asn", "mgmt": "172.31.98.11/24",
#                       "loopback": "10.0.0.1/32", "bgp": {...},
#                       "interfaces": {name: {"address": "10.1.0.0/31", "description"}}}},
#    "links": [{"a": [device, interface], "b": [device, interface], "circuit": ""}]}

def far_end(design, name, interface):
    """(device, interface, circuit) at the other end of a router's interface, or None."""
    for link in design["links"]:
        for here, there in ((link["a"], link["b"]), (link["b"], link["a"])):
            if list(here) == [name, interface]:
                return there[0], there[1], link.get("circuit") or ""
    return None


def group_of(own_role, far_role):
    if "peer" in (own_role, far_role):
        return "PEER"
    return "CUSTOMER" if own_role == "transit" else "TRANSIT"


def sessions(design, name):
    """A router's BGP sessions: (group, neighbour address, peer AS, description), the
    iBGP ones first."""
    devices = design["devices"]
    own = devices[name]
    reflects = bool(own["bgp"].get("route_reflector"))
    found = [("IBGP", _ip(other["loopback"]), own["asn"], there)
             for there, other in sorted(devices.items())
             if there != name and other["asn"] == own["asn"]
             and bool(other["bgp"].get("route_reflector")) != reflects]
    for interface in sorted(own["interfaces"], key=_natural):
        far = far_end(design, name, interface)
        if far is None or devices[far[0]]["asn"] == own["asn"]:
            continue
        other = devices[far[0]]
        found.append((group_of(own["role"], other["role"]),
                      _ip(other["interfaces"][far[1]]["address"]), other["asn"],
                      far[2] or far[0]))
    return found


def config(design, name):
    """A router's startup configuration: SR Linux `set` lines."""
    devices = design["devices"]
    own = devices[name]
    loopback = _ip(own["loopback"])
    lines = []

    def interface(port, address, description=""):
        lines.append(f"set / interface {port} admin-state enable")
        if description:
            lines.append(f'set / interface {port} description "{description}"')
        lines.extend([f"set / interface {port} subinterface 0 ipv4 admin-state enable",
                      f"set / interface {port} subinterface 0 ipv4 address {address}",
                      f"{NI} interface {port}.0"])

    inside = []
    for port in sorted(own["interfaces"], key=_natural):
        said = own["interfaces"][port]
        interface(port, said["address"], said.get("description", ""))
        far = far_end(design, name, port)
        if far and devices[far[0]]["asn"] == own["asn"]:
            inside.append(port)
    interface("lo0", own["loopback"])

    if inside:
        ospf = f"{NI} protocols ospf instance main"
        lines.extend([f"{ospf} version ospf-v2", f"{ospf} admin-state enable",
                      f"{ospf} router-id {loopback}"])
        lines.extend(f"{ospf} area 0.0.0.0 interface {port}.0 interface-type point-to-point"
                     for port in inside)
        lines.append(f"{ospf} area 0.0.0.0 interface lo0.0 passive true")

    originated = list(own["bgp"].get("originate") or ())
    if originated:
        lines.append(f"{NI} next-hop-groups group BLACKHOLE blackhole")
        lines.extend(f"{NI} static-routes route {prefix} next-hop-group BLACKHOLE"
                     for prefix in originated)
        lines.extend(f"set / routing-policy prefix-set ORIGINATED prefix {prefix} "
                     f"mask-length-range exact" for prefix in originated)

    def policy(title, statements, default="reject"):
        at = f"set / routing-policy policy {title}"
        lines.append(f"{at} default-action policy-result {default}")
        for number, (match, actions) in enumerate(statements, 1):
            here = f"{at} statement {number * 10}"
            if match:
                lines.append(f"{here} match {match}")
            lines.append(f"{here} action policy-result accept")
            lines.extend(f"{here} action {action}" for action in actions)

    own_routes = [("prefix prefix-set ORIGINATED", ())] if originated else []
    mine = sessions(design, name)
    groups = list(dict.fromkeys(group for group, *_ in mine))
    preference = own["bgp"].get("local_preference") or {}
    for group in groups:
        if group == "IBGP":
            policy("IBGP-IN", [], default="accept")
            policy("IBGP-OUT", [*own_routes, ("protocol bgp", ())])
            continue
        value = preference.get(group)
        policy(f"{group}-IN", [("", (("bgp local-preference operation set",
                                      f"bgp local-preference value {value}")
                                     if value else ()))])
        policy(f"{group}-OUT", own_routes)

    bgp = f"{NI} protocols bgp"
    lines.extend([f"{bgp} autonomous-system {own['asn']}", f"{bgp} router-id {loopback}",
                  f"{bgp} afi-safi ipv4-unicast admin-state enable"])
    for group in groups:
        peers = {asn for one, _, asn, _ in mine if one == group}
        if len(peers) != 1:
            raise ValueError(f"{name}: group {group} has neighbours in {sorted(peers)}")
        at = f"{bgp} group {group}"
        lines.append(f"{at} peer-as {peers.pop()}")
        if group == "IBGP":
            lines.append(f"{at} transport local-address {loopback}")
            if own["bgp"].get("route_reflector"):
                lines.extend([f"{at} route-reflector client true",
                              f"{at} route-reflector cluster-id {loopback}"])
            if own["role"] == "edge":
                lines.append(f"{at} next-hop-self true")
        lines.extend([f"{at} export-policy [ {group}-OUT ]",
                      f"{at} import-policy [ {group}-IN ]"])
    for group, address, _, description in mine:
        lines.extend([f"{bgp} neighbor {address} peer-group {group}",
                      f'{bgp} neighbor {address} description "{description}"'])
    return "\n".join(lines) + "\n"


def _short(interface):
    """An interface as containerlab names it: ethernet-1/3 is e1-3."""
    return re.sub(r"^ethernet-(\d+)/(\d+)$", r"e\1-\2", interface)


def clab(design):
    """The containerlab topology."""
    devices = design["devices"]
    mgmt = ipaddress.ip_interface(next(iter(devices.values()))["mgmt"]).network
    return {
        "name": "holddown-fabric",
        "mgmt": {"network": "holddown-fabric-mgmt", "ipv4-subnet": str(mgmt)},
        "topology": {
            "kinds": {KIND: {"image": IMAGE, "type": TYPE}},
            "nodes": {name: {"kind": KIND, "mgmt-ipv4": _ip(said["mgmt"]),
                             "startup-config": f"{name}.cli"}
                      for name, said in devices.items()},
            "links": [{"endpoints": [f"{link['a'][0]}:{_short(link['a'][1])}",
                                     f"{link['b'][0]}:{_short(link['b'][1])}"]}
                      for link in design["links"]]}}


def device_list(design):
    """The device list of holddown-srlinux-mcp."""
    return {name: {"host": _ip(said["mgmt"]), **LOGIN}
            for name, said in design["devices"].items()}


def topology(design):
    """Holddown's topology file, built the way Holddown builds it from NetBox itself."""
    from holddown.topology import Port, from_source, parse
    devices = design["devices"]
    ports = [Port(name, port, ((said["address"], ""),))
             for name, own in devices.items() for port, said in own["interfaces"].items()]
    ports += [Port(name, "lo0", ((own["loopback"], "loopback"),))
              for name, own in devices.items()]
    raw = from_source({name: own["site"] for name, own in devices.items()}, ports,
                      [(*link["a"], *link["b"], link.get("circuit") or "")
                       for link in design["links"]])
    for said in raw["devices"].values():
        said.pop("vrfs")
    parse(raw)
    return raw


def environments(design):
    """{router: environment}, for a policy's `devices` list."""
    return {name: said["env"] for name, said in design["devices"].items()}


# --- reading NetBox ---------------------------------------------------------------------

def _rest(environment, path, filters, fields):
    """Every object of a kind from NetBox's REST API, a page at a time."""
    url, token = environment.get("NETBOX_URL"), environment.get("NETBOX_TOKEN")
    if not url or not token:
        raise SystemExit("render: NETBOX_URL and NETBOX_TOKEN are not set (see --settings)")
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    rows, query = [], {**filters, "fields": ",".join(fields), "limit": 100}
    while True:
        asked = urllib.parse.urlencode({**query, "offset": len(rows)})
        request = urllib.request.Request(
            f"{url.rstrip('/')}/api/{path}/?{asked}",
            headers={"Authorization": f"{scheme} {token}", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=30) as reply:
                page = json.load(reply)
        except urllib.error.HTTPError as error:
            raise SystemExit(f"render: NetBox answered {error.code} {error.reason} for "
                             f"{path}: the token must be able to view devices, interfaces "
                             f"and IP addresses") from None
        rows += page["results"]
        if not page.get("next") or not page["results"]:
            return rows


def read(environment):
    """The design from NetBox: the devices of the lab's tenant."""
    def name_of(value):
        return (value or {}).get("name") or ""

    rows = _rest(environment, "dcim/devices", {"tenant": TENANT}, [
        "name", "site", "role", "tags", "custom_fields", "primary_ip4",
        "local_context_data"])
    if not rows:
        raise SystemExit(f"render: NetBox has no device of the tenant {TENANT}: run "
                         f"netbox_load.py first")
    devices, links, seen = {}, [], set()
    for row in sorted(rows, key=lambda row: _natural(row["name"])):
        name = row["name"]
        env = [tag["name"][4:] for tag in row.get("tags") or ()
               if tag.get("name", "").startswith("env:")]
        ports = _rest(environment, "dcim/interfaces", {"device": name}, [
            "id", "name", "description", "mgmt_only", "connected_endpoints",
            "connected_endpoints_type", "link_peers", "link_peers_type"])
        held = {}
        for one in _rest(environment, "ipam/ip-addresses", {"device": name},
                         ["address", "assigned_object_id"]):
            held[one["assigned_object_id"]] = one["address"]
        own = devices[name] = {
            "role": (row.get("role") or {}).get("slug") or "", "site": name_of(row["site"]),
            "env": env[0] if len(env) == 1 else "production",
            "asn": (row.get("custom_fields") or {}).get("local_asn"),
            "mgmt": (row.get("primary_ip4") or {}).get("address"), "loopback": "",
            "bgp": (row.get("local_context_data") or {}).get("bgp") or {}, "interfaces": {}}
        for port in ports:
            address = held.get(port["id"])
            if port.get("mgmt_only") or not address:
                continue
            if port["name"] == "lo0":
                own["loopback"] = address
                continue
            own["interfaces"][port["name"]] = {"address": address,
                                               "description": port.get("description") or ""}
            if port.get("connected_endpoints_type") != "dcim.interface":
                continue
            circuit = ""
            if port.get("link_peers_type") == "circuits.circuittermination":
                circuit = next((str((peer.get("circuit") or {}).get("cid") or "")
                                for peer in port.get("link_peers") or ()), "")
            for far in port.get("connected_endpoints") or ():
                ends = sorted([[name, port["name"]], [name_of(far.get("device")), far["name"]]],
                              key=lambda end: (_natural(end[0]), _natural(end[1])))
                if str(ends) not in seen:
                    seen.add(str(ends))
                    links.append({"a": ends[0], "b": ends[1], "circuit": circuit})
        for needed in ("asn", "mgmt", "loopback"):
            if not own[needed]:
                raise SystemExit(f"render: {name} has no {needed} in NetBox")
    links.sort(key=lambda link: (bool(link["circuit"]), _natural(link["a"][0]),
                                 _natural(link["a"][1])))
    return {"devices": devices, "links": links}


def settings(path):
    """NETBOX_URL and the rest: the environment, with the lines of a settings file."""
    found = dict(os.environ)
    if path:
        for line in Path(path).expanduser().read_text().splitlines():
            key, sep, value = line.strip().partition("=")
            if sep and key and not key.startswith("#"):
                found[key.strip()] = value.strip().strip("'\"")
    return found


NOTE = "# Written by render.py from NetBox: change the design there, not here.\n"


def write(design, folder):
    import yaml
    folder = Path(folder)
    for name in design["devices"]:
        (folder / f"{name}.cli").write_text(config(design, name))
    (folder / "holddown.clab.yml").write_text(
        NOTE + "#     containerlab deploy -t lab/fabric/holddown.clab.yml\n"
        + yaml.safe_dump(clab(design), sort_keys=False))
    (folder / "devices.json").write_text(json.dumps(device_list(design), indent=2) + "\n")
    (folder / "topology.yaml").write_text(
        NOTE + "# The routers and links the impact analysis places a change on.\n"
        + yaml.safe_dump(topology(design), sort_keys=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--settings", help="a file with NETBOX_URL and NETBOX_TOKEN")
    parser.add_argument("--out", default=str(HERE), help="where to write (default: here)")
    parser.add_argument("--dump", metavar="FILE", help="only read NetBox, and write the "
                        "design to this JSON file")
    parser.add_argument("--design", metavar="FILE", help="build from a file --dump wrote, "
                        "not from NetBox")
    args = parser.parse_args()
    design = (json.loads(Path(args.design).read_text()) if args.design
              else read(settings(args.settings)))
    if args.dump:
        Path(args.dump).write_text(json.dumps(design, indent=2) + "\n")
        return
    write(design, args.out)
    print(f"render: {len(design['devices'])} routers and {len(design['links'])} links "
          f"written to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
