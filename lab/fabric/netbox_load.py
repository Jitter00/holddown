#!/usr/bin/env python3
"""Write the fabric lab's design to NetBox: the first step, before any router exists.

    NETBOX_URL=http://netbox:8000 NETBOX_TOKEN=... python3 lab/fabric/netbox_load.py

Needs a token that may write, and only Python's standard library. Safe to run again: every
object is looked up first and made only where it is missing; a device is also set to the
values below, so a change to the design here reaches NetBox. `render.py` then builds the
routers' configuration from what NetBox holds.

How the design is held
- One tenant, `holddown-fabric`, on everything: it is how `render.py` finds the lab.
- Sites: `dc1` for the leaves, spines and edges; `transit-a` and `peer-b` for the two
  routers that stand for other networks.
- Environment: tag `env:production` or `env:lab` on the device, which Holddown reads.
- Local AS: custom field `local_asn` on the device.
- Links: a cable between two interfaces inside the fabric; towards the transit and the
  peer, a circuit with a cable to each termination.
- Addresses: IPAM, the loopback with the role `loopback`, the management address as the
  device's primary address on an interface marked `mgmt_only`.
- What NetBox has no model for is in the device's local config context, under `bgp`:
  `route_reflector`, the prefixes it originates (`originate`) and the local preference of
  what it learns from each kind of neighbour (`local_preference`).
"""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

TENANT = "holddown-fabric"
FABRIC_AS, TRANSIT_AS, PEER_AS = 65000, 64496, 64497
SITES = {"dc1": [FABRIC_AS], "transit-a": [TRANSIT_AS], "peer-b": [PEER_AS]}
ROLES = {"leaf": "4caf50", "spine": "2196f3", "edge": "ff9800",
         "transit": "9e9e9e", "peer": "607d8b"}
ENVS = {"production": "f44336", "lab": "4caf50"}
PREFIXES = {"10.0.0.0/24": "Fabric loopbacks", "10.1.0.0/24": "Fabric links",
            "192.0.2.0/24": "Links to transit and peers",
            "172.31.97.0/24": "Management", "203.0.113.0/24": "Announced to the Internet"}

# name: (role, site, environment, AS, loopback, management, config context)
DEVICES = {
    "leaf1": ("leaf", "dc1", "production", FABRIC_AS, "10.0.0.1/32", "172.31.97.11/24",
              {"bgp": {"originate": ["203.0.113.0/25"]}}),
    "leaf2": ("leaf", "dc1", "production", FABRIC_AS, "10.0.0.2/32", "172.31.97.12/24",
              {"bgp": {"originate": ["203.0.113.128/25"]}}),
    "spine1": ("spine", "dc1", "production", FABRIC_AS, "10.0.0.3/32", "172.31.97.13/24",
               {"bgp": {"route_reflector": True}}),
    "spine2": ("spine", "dc1", "production", FABRIC_AS, "10.0.0.4/32", "172.31.97.14/24",
               {"bgp": {"route_reflector": True}}),
    "edge1": ("edge", "dc1", "production", FABRIC_AS, "10.0.0.5/32", "172.31.97.15/24",
              {"bgp": {"originate": ["203.0.113.0/24"],
                       "local_preference": {"TRANSIT": 100, "PEER": 200}}}),
    "edge2": ("edge", "dc1", "production", FABRIC_AS, "10.0.0.6/32", "172.31.97.16/24",
              {"bgp": {"originate": ["203.0.113.0/24"],
                       "local_preference": {"TRANSIT": 100, "PEER": 200}}}),
    "transit1": ("transit", "transit-a", "lab", TRANSIT_AS, "198.51.100.1/32",
                 "172.31.97.17/24",
                 {"bgp": {"originate": ["0.0.0.0/0", "198.51.100.0/24", "198.18.0.0/24"]}}),
    "peer1": ("peer", "peer-b", "lab", PEER_AS, "198.18.0.1/32", "172.31.97.18/24",
              {"bgp": {"originate": ["198.18.0.0/24"]}}),
}

# (device, port, address, device, port, address): each leaf and each edge to both spines.
CABLES = [
    ("leaf1", 1, "10.1.0.0/31", "spine1", 1, "10.1.0.1/31"),
    ("leaf1", 2, "10.1.0.2/31", "spine2", 1, "10.1.0.3/31"),
    ("leaf2", 1, "10.1.0.4/31", "spine1", 2, "10.1.0.5/31"),
    ("leaf2", 2, "10.1.0.6/31", "spine2", 2, "10.1.0.7/31"),
    ("edge1", 1, "10.1.0.8/31", "spine1", 3, "10.1.0.9/31"),
    ("edge1", 2, "10.1.0.10/31", "spine2", 3, "10.1.0.11/31"),
    ("edge2", 1, "10.1.0.12/31", "spine1", 4, "10.1.0.13/31"),
    ("edge2", 2, "10.1.0.14/31", "spine2", 4, "10.1.0.15/31"),
]
# (circuit, provider, type, A end, Z end): the A end is ours.
CIRCUITS = [
    ("TRANSIT-01", "transit-a", "transit",
     ("edge1", 3, "192.0.2.0/31"), ("transit1", 1, "192.0.2.1/31")),
    ("TRANSIT-02", "transit-a", "transit",
     ("edge2", 3, "192.0.2.2/31"), ("transit1", 2, "192.0.2.3/31")),
    ("PNI-01", "peer-b", "peering",
     ("edge2", 4, "192.0.2.4/31"), ("peer1", 1, "192.0.2.5/31")),
]


class Api:
    def __init__(self, url, token):
        self.base = url.rstrip("/") + "/api/"
        scheme = "Bearer" if token.startswith("nbt_") else "Token"
        self.headers = {"Authorization": f"{scheme} {token}", "Accept": "application/json",
                        "Content-Type": "application/json"}
        self.created = self.found = 0

    def call(self, method, path, body=None, query=None):
        url = self.base + path + ("?" + urllib.parse.urlencode(query) if query else "")
        request = urllib.request.Request(
            url, json.dumps(body).encode() if body is not None else None,
            method=method, headers=self.headers)
        try:
            with urllib.request.urlopen(request, timeout=30) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as error:
            raise SystemExit(f"{method} {path}: {error.code} "
                             f"{error.read().decode()[:400]}") from None

    def ensure(self, path, lookup, payload, update=False):
        """The object the lookup finds, made from the payload where there is none; with
        `update`, one that exists is set to the payload."""
        rows = self.call("GET", path, query=lookup)["results"]
        if len(rows) > 1:
            raise SystemExit(f"{path} {lookup}: {len(rows)} objects, expected one")
        if not rows:
            self.created += 1
            return self.call("POST", path, payload)
        self.found += 1
        return self.call("PATCH", f"{path}{rows[0]['id']}/", payload) if update else rows[0]


def named(api, path, name, **more):
    return api.ensure(path, {"slug": name}, {"name": name, "slug": name, **more})


def load(api):
    tenant = named(api, "tenancy/tenants/", TENANT,
                   description="Holddown's fabric lab (lab/fabric)")["id"]
    rir = api.ensure("ipam/rirs/", {"slug": "private"},
                     {"name": "Private (RFC 6996)", "slug": "private", "is_private": True})
    sites = {}
    for name, numbers in SITES.items():
        site = named(api, "dcim/sites/", name, status="active", tenant=tenant)
        asns = [api.ensure("ipam/asns/", {"asn": number},
                           {"asn": number, "rir": rir["id"], "tenant": tenant})["id"]
                for number in numbers]
        api.call("PATCH", f"dcim/sites/{site['id']}/", {"asns": asns})
        sites[name] = site["id"]
    api.ensure("extras/custom-fields/", {"name": "local_asn"}, {
        "name": "local_asn", "label": "Local AS", "type": "integer",
        "object_types": ["dcim.device"], "validation_minimum": 1,
        "validation_maximum": 4294967295,
        "description": "BGP autonomous system number configured on the device"})
    roles = {name: named(api, "dcim/device-roles/", name, color=colour)["id"]
             for name, colour in ROLES.items()}
    tags = {name: api.ensure("extras/tags/", {"slug": f"env-{name}"}, {
        "name": f"env:{name}", "slug": f"env-{name}", "color": colour,
        "description": f"Environment: {name}"})["id"] for name, colour in ENVS.items()}
    nokia = named(api, "dcim/manufacturers/", "nokia")["id"]
    model = api.ensure("dcim/device-types/", {"slug": "7220-ixr-d2l"}, {
        "manufacturer": nokia, "model": "7220 IXR-D2L", "slug": "7220-ixr-d2l",
        "u_height": 1})["id"]
    platform = named(api, "dcim/platforms/", "srlinux", manufacturer=nokia)["id"]
    for prefix, what in PREFIXES.items():
        api.ensure("ipam/prefixes/", {"prefix": prefix, "vrf_id": "null"}, {
            "prefix": prefix, "status": "container" if prefix.endswith("/24") and
            prefix != "172.31.97.0/24" else "active", "tenant": tenant, "description": what})

    def interface(device, name, kind, description="", mgmt=False):
        return api.ensure("dcim/interfaces/", {"device_id": device, "name": name}, {
            "device": device, "name": name, "type": kind, "mgmt_only": mgmt,
            "description": description}, update=True)

    def address(port, value, role=None):
        return api.ensure("ipam/ip-addresses/", {"address": value, "vrf_id": "null"}, {
            "address": value, "status": "active", "tenant": tenant,
            "assigned_object_type": "dcim.interface", "assigned_object_id": port["id"],
            **({"role": role} if role else {})})

    devices = {}
    for name, (role, site, env, asn, loopback, mgmt, context) in DEVICES.items():
        device = api.ensure("dcim/devices/", {"name": name, "tenant_id": tenant}, {
            "name": name, "site": sites[site], "tenant": tenant, "device_type": model,
            "role": roles[role], "platform": platform, "status": "active",
            "tags": [tags[env]], "custom_fields": {"local_asn": asn},
            "local_context_data": context}, update=True)
        devices[name] = device["id"]
        address(interface(device["id"], "lo0", "virtual", "loopback"), loopback, "loopback")
        primary = address(interface(device["id"], "mgmt0", "1000base-t", "management", True),
                          mgmt)
        api.call("PATCH", f"dcim/devices/{device['id']}/", {"primary_ip4": primary["id"]})

    def port(device, number, value, far):
        made = interface(devices[device], f"ethernet-1/{number}", "25gbase-x-sfp28",
                         f"to {far}")
        address(made, value)
        return made

    def cable(a, b):
        api.created += 1
        api.call("POST", "dcim/cables/", {
            "a_terminations": [{"object_type": a[0], "object_id": a[1]}],
            "b_terminations": [{"object_type": b[0], "object_id": b[1]}],
            "status": "connected", "tenant": tenant})

    for one, here, a, two, there, b in CABLES:
        first, second = port(one, here, a, two), port(two, there, b, one)
        if not first.get("cable") and not second.get("cable"):
            cable(("dcim.interface", first["id"]), ("dcim.interface", second["id"]))
    for cid, provider, kind, a_end, z_end in CIRCUITS:
        circuit = api.ensure("circuits/circuits/", {"cid": cid}, {
            "cid": cid, "provider": named(api, "circuits/providers/", provider)["id"],
            "type": named(api, "circuits/circuit-types/", kind)["id"],
            "status": "active", "tenant": tenant})
        for side, (device, number, value), far in (("A", a_end, z_end[0]),
                                                   ("Z", z_end, a_end[0])):
            made = port(device, number, value, f"{far} ({cid})")
            end = api.ensure("circuits/circuit-terminations/",
                             {"circuit_id": circuit["id"], "term_side": side}, {
                "circuit": circuit["id"], "term_side": side, "termination_type": "dcim.site",
                "termination_id": sites[DEVICES[device][1]]})
            if not made.get("cable"):
                cable(("dcim.interface", made["id"]),
                      ("circuits.circuittermination", end["id"]))


def main():
    url, token = os.environ.get("NETBOX_URL"), os.environ.get("NETBOX_TOKEN")
    if not url or not token:
        sys.exit("netbox_load: set NETBOX_URL and NETBOX_TOKEN (a token that may write)")
    api = Api(url, token)
    load(api)
    print(f"netbox: made {api.created}, already there {api.found}")


if __name__ == "__main__":
    main()
