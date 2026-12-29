"""Which changes does IOS XE's confirmed-commit timer undo?

Talks NETCONF to one router directly (no MCP server, no watchdog). For each case:
read running, edit the candidate, confirmed commit with a timer and a persist id, close
the session, wait past the timer, read running again. If the change is still there, try
cancel-commit, then put back what the case changed, and nothing else. The command line is
read as well, because NETCONF's reading can be wrong for a while; the run stops if the
command line does not end up as it was. Nothing is saved to startup.

usage: timer_test.py DEVICES_JSON ROUTER [--timer 30] [--only name,name] [--list]
                     [--interface GigabitEthernet3] [--as 65002] [--neighbor 10.0.2.1]
       results go to results-<router>.json next to this file

The last three say what the cases change; the defaults are this lab's xe2. For another
router give an interface that is not the one you manage it over (one case shuts it down),
the AS number of its BGP process and a neighbour it already has. They are checked against
the router before anything is changed.
"""
import argparse
import copy
import difflib
import json
import pathlib
import re
import sys
import time

from lxml import etree
from ncclient import manager
from ncclient.operations import RPCError
from netmiko import ConnectHandler

NATIVE = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"
BASE = "urn:ietf:params:xml:ns:netconf:base:1.0"
FILTER = ("subtree", f"<native xmlns='{NATIVE}'/>")
PERSIST = "xe-timer-test"
OP = f"{{{BASE}}}operation"


def ns(module):
    return f"http://cisco.com/ns/yang/Cisco-IOS-XE-{module}"


def split_interface(name):
    """GigabitEthernet3 -> (GigabitEthernet, 3), as the model names it."""
    found = re.fullmatch(r"([A-Za-z]+)(\d[\d/.]*)", name)
    if not found:
        raise argparse.ArgumentTypeError(f"{name!r}: give the full name, such as GigabitEthernet3")
    return found.groups()


def build_cases(kind, number, asn, neighbor):
    """name -> (what it is in CLI words, body of <native>)

    undo="..." marks what the case changes, a list entry (found by its first leaf) or a
    value: only that is compared and restored. unless="..." marks a parent that the case
    creates when the router has no such CLI line; it is then removed as a whole. The marks
    are not sent to the router.
    """
    interface = f"{kind}{number}"
    return {
        "if-description": (f"interface {interface} description", f"""
            <interface><{kind}><name>{number}</name>
            <description undo="value">timer test</description>
            </{kind}></interface>"""),
        "static-route": ("ip route 198.51.100.0/24 Null0", """
            <ip><route><ip-route-interface-forwarding-list undo="entry">
            <prefix>198.51.100.0</prefix>
            <mask>255.255.255.0</mask><fwd-list><fwd>Null0</fwd></fwd-list>
            </ip-route-interface-forwarding-list></route></ip>"""),
        "bgp-neighbor": (f"router bgp {asn} / neighbor 192.0.2.99 remote-as 65099", f"""
            <router><bgp xmlns="{ns('bgp')}"><id>{asn}</id><neighbor undo="entry">
            <id>192.0.2.99</id>
            <remote-as>65099</remote-as></neighbor></bgp></router>"""),
        "bgp-neighbor-descr": (f"router bgp {asn} / neighbor {neighbor} description", f"""
            <router><bgp xmlns="{ns('bgp')}"><id>{asn}</id><neighbor><id>{neighbor}</id>
            <description undo="value">timer test</description></neighbor></bgp></router>"""),
        # /25, because a /24 here is stored without its mask and would not be found again
        "bgp-af-network": (f"router bgp {asn} / address-family ipv4 / network 198.51.100.0/25", f"""
            <router><bgp xmlns="{ns('bgp')}"><id>{asn}</id><address-family><no-vrf>
            <ipv4>
            <af-name>unicast</af-name><ipv4-unicast><network><with-mask undo="entry">
            <number>198.51.100.0</number>
            <mask>255.255.255.128</mask></with-mask></network></ipv4-unicast></ipv4></no-vrf>
            </address-family></bgp></router>"""),
        "ospf-network": ("router ospf 1 / network 198.51.100.0 0.0.0.255 area 0", f"""
            <router><router-ospf xmlns="{ns('ospf')}"><ospf><process-id unless="router ospf 1">
            <id>1</id>
            <network undo="entry"><ip>198.51.100.0</ip><wildcard>0.0.0.255</wildcard><area>0</area>
            </network>
            </process-id></ospf></router-ospf></router>"""),
        "ospf-new-process": ("router ospf 99 / router-id 10.99.99.99", f"""
            <router><router-ospf xmlns="{ns('ospf')}"><ospf><process-id undo="entry"><id>99</id>
            <router-id>10.99.99.99</router-id></process-id></ospf></router-ospf></router>"""),
        "if-ospf-cost": (f"interface {interface} / ip ospf cost 77", f"""
            <interface><{kind}><name>{number}</name><ip>
            <router-ospf xmlns="{ns('ospf')}"><ospf><cost undo="value">77</cost></ospf>
            </router-ospf>
            </ip></{kind}></interface>"""),
        "isis-metric": ("router isis 1 / max-lsp-lifetime 1000", f"""
            <router><isis-container xmlns="{ns('isis')}"><isis unless="router isis 1">
            <area-tag>1</area-tag>
            <max-lsp-lifetime undo="value">1000</max-lsp-lifetime></isis></isis-container>
            </router>"""),
        "prefix-list": ("ip prefix-list TIMER-TEST seq 5 permit 198.51.100.0/24", """
            <ip><prefix-lists><prefixes undo="entry"><name>TIMER-TEST</name><no>5</no>
            <action>permit</action>
            <ip>198.51.100.0/24</ip></prefixes></prefix-lists></ip>"""),
        "route-map": ("route-map TIMER-TEST permit 10 / set metric 5", f"""
            <route-map undo="entry"><name>TIMER-TEST</name>
            <route-map-without-order-seq xmlns="{ns('route-map')}"><seq_no>10</seq_no>
            <operation>permit</operation><set><metric><values><value>5</value></values></metric>
            </set>
            </route-map-without-order-seq></route-map>"""),
        "acl": ("ip access-list standard TIMER-TEST / permit 198.51.100.0 0.0.0.255", f"""
            <ip><access-list><standard undo="entry" xmlns="{ns('acl')}"><name>TIMER-TEST</name>
            <access-list-seq-rule><sequence>10</sequence><permit><std-ace>
            <ipv4-address-prefix>198.51.100.0</ipv4-address-prefix><mask>0.0.0.255</mask>
            </std-ace></permit></access-list-seq-rule></standard></access-list></ip>"""),
        "vrf": (f"vrf definition TIMER-TEST / rd {asn}:99", f"""
            <vrf><definition undo="entry"><name>TIMER-TEST</name><rd>{asn}:99</rd>
            <address-family><ipv4/></address-family></definition></vrf>"""),
        "loopback-new": ("interface Loopback99 / ip address 10.99.99.99/32", """
            <interface><Loopback undo="entry"><name>99</name><ip><address><primary>
            <address>10.99.99.99</address><mask>255.255.255.255</mask></primary></address></ip>
            </Loopback></interface>"""),
        "if-secondary-addr": (f"interface {interface} / ip address 198.51.100.1/30 secondary", f"""
            <interface><{kind}><name>{number}</name><ip><address><secondary undo="entry">
            <address>198.51.100.1</address><mask>255.255.255.252</mask><secondary/></secondary>
            </address></ip></{kind}></interface>"""),
        "if-shutdown": (f"interface {interface} / shutdown", f"""
            <interface><{kind}><name>{number}</name><shutdown undo="value"/></{kind}>
            </interface>"""),
        "ntp": ("ntp server 192.0.2.123", f"""
            <ntp><server xmlns="{ns('ntp')}"><server-list undo="entry">
            <ip-address>192.0.2.123</ip-address>
            </server-list></server></ntp>"""),
        "logging-host": ("logging host 192.0.2.124", """
            <logging><host><ipv4-host-list undo="entry"><ipv4-host>192.0.2.124</ipv4-host>
            </ipv4-host-list>
            </host></logging>"""),
        "snmp-location": ("snmp-server location timer-test", f"""
            <snmp-server><location undo="value" xmlns="{ns('snmp')}">timer-test</location>
            </snmp-server>"""),
        "username": ("username timertest privilege 1", """
            <username undo="entry"><name>timertest</name><privilege>1</privilege></username>"""),
        "line-vty": ("line vty 0 4 / exec-timeout 9 0", """
            <line><vty><first>0</first><last>4</last><exec-timeout undo="value"><minutes>9</minutes>
            <seconds>0</seconds></exec-timeout></vty></line>"""),
        "hostname": ("hostname xe2-timer", '<hostname undo="value">xe2-timer</hostname>'),
        "banner": ("banner motd timer test", """
            <banner><motd><banner undo="value">timer test</banner></motd></banner>"""),
        "policy-map": ("class-map + policy-map TIMER-TEST", f"""
            <policy><class-map undo="entry" xmlns="{ns('policy')}"><name>TIMER-TEST</name>
            <prematch>match-any</prematch><match><dscp>ef</dscp></match></class-map>
            <policy-map undo="entry" xmlns="{ns('policy')}"><name>TIMER-TEST</name><class>
            <name>TIMER-TEST</name>
            <action-list><action-type>bandwidth</action-type><bandwidth><percent>10</percent>
            </bandwidth></action-list></class></policy-map></policy>"""),
    }


def connect(device):
    return manager.connect(host=device["host"], port=830, username=device["username"],
                           password=device["password"], hostkey_verify=False,
                           device_params={"name": "iosxe"}, timeout=60,
                           allow_agent=False, look_for_keys=False)


def running(session):
    reply = session.get_config("running", FILTER)
    found = reply.data_ele.find(f"{{{NATIVE}}}native")
    if found is None:
        raise RuntimeError("no <native> in the reply")
    return found


def settled(session, wait=90):
    """Running, read until two readings 6 s apart agree: after a change that needs a
    sync, the datastore lacks parts of the configuration for a while. Two equal readings
    can still both be wrong, so the command line is compared as well."""
    last = running(session)
    end = time.time() + wait
    while time.time() < end:
        time.sleep(6)
        now = running(session)
        if etree.tostring(now, method="c14n") == etree.tostring(last, method="c14n"):
            return now
        last = now
    raise RuntimeError("the running datastore did not settle")


def cli_config(device):
    """The running configuration as the command line shows it, without what changes by itself."""
    text = show(device, ["show running-config"]).get("show running-config", "")
    if "\nhostname " not in text:
        raise RuntimeError("could not read the configuration from the command line")
    return [line for line in text.splitlines()
            if line.strip() and not line.startswith(("!", "Building", "Current configuration"))]


def lines(native):
    """One line per leaf, with its path: easy to diff."""
    out = []

    def walk(element, path):
        tag = etree.QName(element).localname
        here = f"{path}/{tag}"
        children = [c for c in element if isinstance(c.tag, str)]
        if not children:
            out.append(f"{here} = {(element.text or '').strip()}")
            return
        first = children[0]
        if not len(first) and first.text:       # a list key, most of the time
            here = f"{here}[{first.text.strip()}]"
        for child in children:
            walk(child, here)

    walk(native, "")
    return out


def delta(before, after):
    return [line for line in difflib.unified_diff(lines(before), lines(after), lineterm="", n=0)
            if line[:1] in "+-" and line[:3] not in ("+++", "---")]


def parse(body):
    return etree.fromstring(f'<native xmlns="{NATIVE}">{body}</native>')


def unmark(element):
    for part in element.iter():
        for mark in ("undo", "unless"):
            part.attrib.pop(mark, None)
    return element


def payload(body):
    """What is sent: the case body without the marks."""
    config = etree.Element(f"{{{BASE}}}config")
    config.append(unmark(parse(body)))
    return config


def targets(body, cli):
    """The paths, as lists of elements, to what the case changes on a router whose
    command line showed `cli` before."""
    out = []

    def walk(element, path):
        parent = element.get("unless")
        if element.get("undo") or (parent and parent not in cli):
            out.append([*path, element])
            return
        for child in element:
            walk(child, [*path, element])

    for child in parse(body):
        walk(child, [])
    return out


def keys(element):
    """The keys of a list entry in a case body: the leaves before anything nested or marked."""
    out = []
    for child in element:
        if len(child) or child.get("undo") or child.get("unless") or not child.text:
            break
        out.append(child)
    return out


def find(native, path):
    """The element of `native` that `path` leads to, or None."""
    here = native
    for step in path:
        match = keys(step)
        if step is path[-1]:
            match = [] if step.get("undo") == "value" else match[:1]
        here = next((e for e in here.findall(step.tag)
                     if all((e.findtext(k.tag) or "").strip() == k.text.strip() for k in match)),
                    None)
        if here is None:
            return None
    return here


def same(one, other):
    if one is None or other is None:
        return one is other
    return (one.text or "").strip() == (other.text or "").strip() and lines(one) == lines(other)


def restore(before, paths):
    """A <config> that puts back only what the case changed. Anything else is left alone:
    `before` can lack parts of the configuration, and restoring those would delete them."""
    native = etree.Element(f"{{{NATIVE}}}native")
    for path in paths:
        parent = native
        for step in path[:-1]:
            parent = etree.SubElement(parent, step.tag)
            for leaf in keys(step):
                etree.SubElement(parent, leaf.tag).text = leaf.text
        was = find(before, path)
        element = unmark(copy.deepcopy(path[-1] if was is None else was))
        element.set(OP, "remove" if was is None else "replace")
        parent.append(element)
    config = etree.Element(f"{{{BASE}}}config", nsmap={"nc": BASE})
    config.append(native)
    return config


def show(device, commands):
    out = {}
    try:
        with ConnectHandler(device_type="cisco_xe", host=device["host"],
                            username=device["username"], password=device["password"],
                            conn_timeout=30) as ssh:
            for command in commands:
                if command.startswith("clear "):            # asks [confirm]
                    ssh.send_command(command, expect_string=r"confirm")
                    out[command] = ssh.send_command("\n", expect_string=r"#")
                    continue
                out[command] = ssh.send_command(command, read_timeout=60)
    except Exception as error:                  # noqa: BLE001 - a probe, not the test
        out["error"] = repr(error)
    return out


def pending(session):
    try:
        session.validate(source="candidate")
    except RPCError as error:
        return error.tag
    return None


def problems(native, names, host, kind, number, asn, neighbor):
    """Why the chosen cases would not test what they say on this router."""
    out = []
    n = f"{{{NATIVE}}}"
    if any(name.startswith("if-") for name in names):
        found = [e for e in native.findall(f"{n}interface/{n}{kind}")
                 if e.findtext(f"{n}name") == number]
        if not found:
            out.append(f"no interface {kind}{number}: give one with --interface")
        elif host in [e.text for e in found[0].iter(f"{n}address")]:
            out.append(f"{kind}{number} holds {host}, the address this test connects to: "
                       "give another with --interface")
    if any(name.startswith("bgp-") for name in names):
        b = f"{{{ns('bgp')}}}"
        bgp = native.find(f"{n}router/{b}bgp")
        if bgp is None:
            out.append("no BGP process: configure one first, the cases change an existing one")
        elif bgp.findtext(f"{b}id") != str(asn):
            out.append(f"BGP runs in AS {bgp.findtext(f'{b}id')}, not {asn}: give it with --as")
        elif "bgp-neighbor-descr" in names and neighbor not in [
                e.findtext(f"{b}id") for e in bgp.findall(f"{b}neighbor")]:
            out.append(f"no BGP neighbour {neighbor}: give one with --neighbor")
    return out


def cli_delta(before, now):
    return [line for line in difflib.unified_diff(before, now, lineterm="", n=0)
            if line[:1] in "+-" and line[:3] not in ("+++", "---")]


def compare(device, session, before, cli_before, paths, wait=90):
    """What is left of the change, by NETCONF and by the command line. NETCONF's reading can
    be wrong for a while after a sync, so both are repeated until they agree."""
    end = time.time() + wait
    while True:
        now = running(session)
        left = any(not same(find(before, path), find(now, path)) for path in paths)
        cli_left = cli_delta(cli_before, cli_config(device))
        if left == bool(cli_left) or time.time() > end:
            return now, left, cli_left
        time.sleep(6)


def run_case(device, name, case, timer, target):
    what, body = case
    result = {"case": name, "what": what, "timer": timer}
    cli_before = cli_config(device)
    paths = targets(body, cli_before)
    with connect(device) as session:
        before = settled(session)
        wrong = problems(before, [name], device["host"], *target)
        if name == "bgp-af-network" and " address-family ipv4" not in cli_before:
            # the case would create it, and removing it again deactivates the neighbours
            wrong.append("no 'address-family ipv4' under BGP: enter it once under router bgp")
        if wrong:
            result["outcome"] = "skipped"
            result["error"] = "; ".join(wrong)
            return result
        try:
            with session.locked("candidate"):
                session.discard_changes()
                session.edit_config(target="candidate", config=payload(body),
                                    error_option="rollback-on-error")
                session.validate(source="candidate")
                session.commit(confirmed=True, timeout=str(timer), persist=PERSIST)
        except RPCError as error:
            result["outcome"] = "not-loaded"
            result["error"] = f"{error.tag}: {error.message} {getattr(error, 'path', '')}"
            try:
                session.discard_changes()
            except RPCError:
                pass
            return result
        started = time.time()
        result["applied"] = delta(before, running(session))
    time.sleep(max(0, started + timer / 2 - time.time()))
    result["during"] = show(device, ["show netconf-yang datastores"])
    time.sleep(max(0, started + timer + 20 - time.time()))
    with connect(device) as session:
        after, left, cli_left = compare(device, session, before, cli_before, paths)
        result["left_after_timer"] = delta(before, after)
        result["cli_left_after_timer"] = cli_left
        result["pending_after_timer"] = pending(session)
        if left != bool(cli_left):
            result["outcome"] = "readings-disagree"
        elif left:
            result["outcome"] = "NOT-UNDONE"
        else:                                   # no-change: the commit changed nothing we can see
            result["outcome"] = "undone" if result["applied"] else "no-change"
        if left or cli_left:
            try:
                session.cancel_commit(persist_id=PERSIST)
                result["cancel_commit"] = "ok"
            except RPCError as error:
                result["cancel_commit"] = f"{error.tag}: {error.message}"
            result["left_after_cancel"] = delta(before, settled(session))
            for attempt in range(4):            # the router's own sync can hold the lock
                time.sleep(10 if attempt else 0)
                try:
                    with session.locked("candidate"):
                        session.discard_changes()
                        session.edit_config(target="candidate", config=restore(before, paths),
                                            error_option="rollback-on-error")
                        session.commit()
                except RPCError as error:
                    result["restored_by_hand"] = f"{error.tag}: {error.message}"
                    continue
                _, left, cli_left = compare(device, session, before, cli_before, paths)
                result["restored_by_hand"] = not left and not cli_left
                break
    result["cli_left"] = cli_delta(cli_before, cli_config(device))
    result["log"] = show(device, [
        "show logging | include DMI|NETCONF|CONFD|SYNC|ROLLBACK|CFGLOG",
        "show netconf-yang datastores"])
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("devices")
    parser.add_argument("router")
    parser.add_argument("--timer", type=int, default=30)
    parser.add_argument("--only")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--interface", type=split_interface, default="GigabitEthernet3",
                        help="interface to change, not the management one (default: %(default)s)")
    parser.add_argument("--as", dest="asn", type=int, default=65002,
                        help="AS number of the router's BGP process (default: %(default)s)")
    parser.add_argument("--neighbor", default="10.0.2.1",
                        help="existing BGP neighbour to describe (default: %(default)s)")
    args = parser.parse_args()
    target = (*args.interface, args.asn, args.neighbor)
    cases = build_cases(*target)
    if args.list:
        for name, (what, _) in cases.items():
            print(f"{name:22} {what}")
        return
    device = json.loads(pathlib.Path(args.devices).read_text())[args.router]
    names = args.only.split(",") if args.only else list(cases)
    with connect(device) as session:
        wrong = problems(settled(session), names, device["host"], *target)
    if wrong:
        sys.exit("Nothing was changed.\n" + "\n".join(wrong))
    out = pathlib.Path(__file__).with_name(f"results-{args.router}.json")
    results = json.loads(out.read_text()) if out.exists() else []
    version = show(device, ["show version | include Software, Version|uptime",
                            "clear logging"])
    print(version, flush=True)
    for name in names:
        print(f"--- {name}: {cases[name][0]}", flush=True)
        try:
            result = run_case(device, name, cases[name], args.timer, target)
        except Exception as error:              # noqa: BLE001 - keep going, record it
            result = {"case": name, "outcome": "harness-error", "error": repr(error)}
        result["at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        print(f"    {result['outcome']}  applied={len(result.get('applied', []))} "
              f"left={len(result.get('left_after_timer', []))} "
              f"cli_left={len(result.get('cli_left', []))} cancel={result.get('cancel_commit')} "
              f"restored={result.get('restored_by_hand')} "
              f"{result.get('error', '')}", flush=True)
        results.append(result)
        out.write_text(json.dumps(results, indent=1))
        if result.get("cli_left") or result["outcome"] == "harness-error":
            sys.exit("Stopped: the router may not be as it was before this case. Check it first.\n"
                     + "\n".join(result.get("cli_left", [])))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
