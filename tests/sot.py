"""A source of truth in memory that answers the REST calls of holddown.writes the way NetBox
4.7.6 or Nautobot 2.4.47 did when they were asked on 2026-12-30: two routers with a port
each that has nothing (Et5), and a live link between them (Et1)."""
import ipaddress
import re
import urllib.parse

from holddown.inventory import rest

OLD, NOW = "2026-01-01T00:00:00Z", "2999-01-01T00:00:00Z"


class Source:
    def __init__(self, source):
        self.netbox, self.down, self.log, self.ids = source == "netbox", False, [], 100
        self.kinds = {kind: {} for kind in (
            "interfaces", "cables", "prefixes", "ip-addresses", "vlans", "vlan-groups",
            "vrfs")}
        for key, device, name in (("1", "xe1", "Et1"), ("2", "xe2", "Et1"), ("5", "xe1", "Et5"),
                                  ("6", "xe2", "Et5"), ("9", "xe1", "mgmt")):
            self.kinds["interfaces"][key] = {"device": device, "name": name,
                                             "description": "", "mgmt": name == "mgmt"}
        self.kinds["cables"]["10"] = {"ends": ["1", "2"], "status": "connected", "note": ""}
        self.kinds["prefixes"]["20"] = {"prefix": "10.0.0.0/16", "status": "active"}
        self.kinds["prefixes"]["21"] = {"prefix": "10.0.0.0/31", "status": "active"}
        for key, address, on in (("30", "10.0.0.0/31", "1"), ("31", "10.0.0.1/31", "2")):
            self.kinds["ip-addresses"][key] = {"address": address, "status": "active",
                                               "on": [on]}
        self.kinds["vlan-groups"]["40"] = {"name": "access", "slug": "access"}

    def statuses(self, kind):
        return {key: one["status"] for key, one in self.kinds[kind].items()}

    def cable_of(self, port):
        return next((key for key, one in self.kinds["cables"].items()
                     if port in one["ends"]), None)

    def show(self, kind, key):
        one = self.kinds[kind][key]
        status = one.get("status")
        found = {"id": key, "last_updated": one.get("changed", OLD),
                 "description": one.get("description", ""), "name": one.get("name"),
                 "status": {"value": status} if self.netbox else {
                     "id": "s", "name": str(status).capitalize()}}
        if kind == "interfaces":
            cable = self.cable_of(key)
            far = next((p for p in self.kinds["cables"][cable]["ends"] if p != key), None) \
                if cable else None
            end = {"name": self.kinds["interfaces"][far]["name"], "device": {
                "name": self.kinds["interfaces"][far]["device"]}} if far else None
            found |= {"device": {"name": one["device"]}, "mgmt_only": one["mgmt"],
                      "cable": {"id": cable} if cable else None,
                      "connected_endpoints": [end] if end else None,
                      "connected_interface": end}
        elif kind == "cables":
            a, b = one["ends"]
            found |= {"label": "" if self.netbox else one["note"], "description": one["note"]
                      if self.netbox else ""}
            found |= {"a_terminations": [{"object_type": "dcim.interface", "object_id": a}],
                      "b_terminations": [{"object_type": "dcim.interface", "object_id": b}]
                      } if self.netbox else {
                "termination_a_type": "dcim.interface", "termination_a_id": a,
                "termination_b_type": "dcim.interface", "termination_b_id": b}
        elif kind == "prefixes":
            found |= {"prefix": one["prefix"], "vrf": None, "namespace": {"id": "ns"}}
        elif kind == "ip-addresses":
            found |= {"address": one["address"], "vrf": None,
                      "assigned_object_id": (one["on"] or [None])[0],
                      "interfaces": [{"id": on} for on in one["on"]],
                      "parent": {"id": self.parent(one["address"]),
                                 "namespace": {"id": "ns"}}}
        elif kind == "vlans":
            found |= {"vid": one["vid"]}
        elif kind == "vlan-groups":
            found |= {"slug": one["slug"]}
        return found

    def parent(self, address):
        ip = ipaddress.ip_interface(address).ip
        return max(((ipaddress.ip_network(one["prefix"]).prefixlen, key)
                    for key, one in self.kinds["prefixes"].items()
                    if ip in ipaddress.ip_network(one["prefix"])), default=(0, None))[1]

    def matches(self, kind, key, asked):
        one = self.kinds[kind][key]
        for name, value in asked.items():
            if name in ("limit", "depth"):
                continue
            if kind == "ip-addresses" and name == "device":
                ok = any(self.kinds["interfaces"][p]["device"] == value for p in one["on"])
            elif name in ("interface_id", "interfaces"):
                ok = value in one["on"]
            elif name in ("parent", "within") and self.netbox:
                net = ipaddress.ip_network(value)
                ok = (ipaddress.ip_interface(one["address"]).ip in net if name == "parent" else
                      one["prefix"] != value and ipaddress.ip_network(one["prefix"]).subnet_of(
                          net))
            elif name == "parent":
                mine = ipaddress.ip_network(self.kinds["prefixes"][value]["prefix"])
                ok = (self.parent(one["address"]) == value if kind == "ip-addresses" else
                      key != value and ipaddress.ip_network(one["prefix"]).subnet_of(mine))
            elif name == "name__isw":
                ok = one["name"].startswith(value)
            elif name == "address":
                ok = one["address"].split("/")[0] == value
            elif name in ("group", "vlan_group"):
                ok = one["group"] == value
            else:
                ok = str(one.get(name)) == value
            if not ok:
                return False
        return True

    def add(self, kind, **fields):
        self.ids += 1
        self.kinds[kind][str(self.ids)] = fields
        return self.show(kind, str(self.ids))

    def allocate(self, place, body):
        status = body["status"] if self.netbox else body["status"]["name"].lower()
        note, key = body["description"], place.split("/")[-3]
        if "available-vlans" in place:
            used = {one["vid"] for one in self.kinds["vlans"].values()}
            made = self.add("vlans", vid=next(v for v in range(300, 400) if v not in used),
                            name=body["name"], status=status, description=note,
                            group="access")
            return made if self.netbox else {"count": 20, "results": made}
        net = ipaddress.ip_network(self.kinds["prefixes"][key]["prefix"])
        if "available-ips" in place:
            used = {one["address"].split("/")[0] for one in self.kinds["ip-addresses"].values()}
            free = next((ip for ip in (net if net.prefixlen >= 31 else net.hosts())
                         if str(ip) not in used), None)
            if free is None:
                raise rest.Answered("answered 409 Conflict", 409)
            return self.add("ip-addresses", address=f"{free}/{net.prefixlen}", status=status,
                            description=note, on=[])
        # Only prefixes are looked at, not the addresses in them, as NetBox does.
        taken = [ipaddress.ip_network(one["prefix"]) for k, one in
                 self.kinds["prefixes"].items() if k != key]
        free = next(sub for sub in net.subnets(new_prefix=body["prefix_length"])
                    if not any(sub.overlaps(one) for one in taken))
        return self.add("prefixes", prefix=str(free), status=status, description=note)

    def __call__(self, source, settings, path, body=None, method=None):
        if self.down:
            raise rest.Answered(f"{source} answered 503 Service Unavailable", 503)
        place, _, query = path.partition("?")
        asked = dict(urllib.parse.parse_qsl(query))
        if body is not None or method:
            self.log.append((method or "POST", place, body))
        if place == "/api/graphql/":
            [name] = body["variables"]["name"]
            rows = [{**self.show("interfaces", key), "ip_addresses": [
                self.show("ip-addresses", ip) for ip, held in
                self.kinds["ip-addresses"].items() if key in held["on"]]}
                for key, one in self.kinds["interfaces"].items() if one["device"] == name]
            return {"data": {"devices": [{"interfaces": rows}]}}
        if place.endswith("/ip-address-to-interface/"):
            self.kinds["ip-addresses"][body["ip_address"]]["on"].append(body["interface"])
            return {"id": "x"}
        if place.endswith("/vrf-prefix-assignments/"):
            self.kinds["vrfs"][body["vrf"]]["prefix"] = body["prefix"]
            return {"id": "x"}
        if "/available-" in place:
            if body is not None:
                return self.allocate(place, body)
            return [300, 301] if "vlans" in place else [{"prefix": "10.0.0.2/31"},
                                                        {"prefix": "10.0.0.4/30"}]
        parts = place.strip("/").split("/")
        kind, key = parts[2], (parts[3] if len(parts) > 3 else None)
        if parts[-1] == "trace":
            cable = self.cable_of(key)
            if not cable:
                return []
            near, far = (self.show("interfaces", end) for end in sorted(
                self.kinds["cables"][cable]["ends"], key=lambda end: end != key))
            wrap = (lambda node: [node]) if self.netbox else (lambda node: node)
            return [[wrap(near), {"id": cable}, wrap(far)]]
        if key is None and body is None:
            return {"results": [self.show(kind, one) for one in self.kinds[kind]
                                if self.matches(kind, one, asked)]}
        if key is None:
            return self.create(kind, body)
        if key not in self.kinds[kind]:
            raise rest.Answered(f"{source} answered 404 Not Found", 404)
        if method == "DELETE":
            del self.kinds[kind][key]
            return None
        if method == "PATCH":
            one = self.kinds[kind][key]
            for name, value in body.items():
                if name == "status":
                    one["status"] = value if self.netbox else value["name"].lower()
                elif name == "assigned_object_id":
                    one["on"] = [value]
                elif name != "assigned_object_type":
                    one["note" if kind == "cables" else name] = value
            one["changed"] = NOW
        return self.show(kind, key)

    def create(self, kind, body):
        status = body.get("status")
        status = status if self.netbox or not status else status["name"].lower()
        if kind == "cables":
            ends = [body[f"{side}_terminations"][0]["object_id"] if self.netbox else
                    body[f"termination_{side}_id"] for side in "ab"]
            if any(map(self.cable_of, ends)):
                raise rest.Answered("answered 400 Bad Request", 400)
            return self.add(kind, ends=ends, status=status, note=body.get("description")
                            or body.get("label") or "")
        if kind == "ip-addresses":
            on = body.get("assigned_object_id")
            return self.add(kind, address=body["address"], status=status,
                            on=[on] if on else [])
        assert kind == "vrfs" and re.fullmatch(r"[\w-]+", body["name"])
        return self.add(kind, name=body["name"])
