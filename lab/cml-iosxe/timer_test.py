"""Which changes does IOS XE's confirmed-commit timer undo?

Talks NETCONF to one router directly (no MCP server, no watchdog). For each case:
read running, edit the candidate, confirmed commit with a timer and a persist id, close
the session, wait past the timer, read running again. If the change is still there, try
cancel-commit, then put the touched parts back by hand. Nothing is saved to startup.

usage: xe_timer_test.py DEVICES_JSON ROUTER [--timer 30] [--only name,name] [--list]
       results go to results-<router>.json next to this file
"""
import argparse
import copy
import difflib
import json
import pathlib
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


# name -> (what it is in CLI words, body of <native>)
CASES = {
    "if-description": ("interface Gi3 description", """
        <interface><GigabitEthernet><name>3</name><description>timer test</description>
        </GigabitEthernet></interface>"""),
    "static-route": ("ip route 198.51.100.0/24 Null0", """
        <ip><route><ip-route-interface-forwarding-list><prefix>198.51.100.0</prefix>
        <mask>255.255.255.0</mask><fwd-list><fwd>Null0</fwd></fwd-list>
        </ip-route-interface-forwarding-list></route></ip>"""),
    "bgp-neighbor": ("router bgp 65002 / neighbor 192.0.2.99 remote-as 65099", f"""
        <router><bgp xmlns="{ns('bgp')}"><id>65002</id><neighbor><id>192.0.2.99</id>
        <remote-as>65099</remote-as></neighbor></bgp></router>"""),
    "bgp-neighbor-descr": ("router bgp 65002 / neighbor 10.0.2.1 description", f"""
        <router><bgp xmlns="{ns('bgp')}"><id>65002</id><neighbor><id>10.0.2.1</id>
        <description>timer test</description></neighbor></bgp></router>"""),
    "bgp-af-network": ("router bgp 65002 / address-family ipv4 / network 198.51.100.0/24", f"""
        <router><bgp xmlns="{ns('bgp')}"><id>65002</id><address-family><no-vrf><ipv4>
        <af-name>unicast</af-name><ipv4-unicast><network><with-mask><number>198.51.100.0</number>
        <mask>255.255.255.0</mask></with-mask></network></ipv4-unicast></ipv4></no-vrf>
        </address-family></bgp></router>"""),
    "ospf-network": ("router ospf 1 / network 198.51.100.0 0.0.0.255 area 0", f"""
        <router><router-ospf xmlns="{ns('ospf')}"><ospf><process-id><id>1</id>
        <network><ip>198.51.100.0</ip><wildcard>0.0.0.255</wildcard><area>0</area></network>
        </process-id></ospf></router-ospf></router>"""),
    "ospf-new-process": ("router ospf 99 / router-id 10.99.99.99", f"""
        <router><router-ospf xmlns="{ns('ospf')}"><ospf><process-id><id>99</id>
        <router-id>10.99.99.99</router-id></process-id></ospf></router-ospf></router>"""),
    "if-ospf-cost": ("interface Gi3 / ip ospf cost 77", f"""
        <interface><GigabitEthernet><name>3</name><ip>
        <router-ospf xmlns="{ns('ospf')}"><ospf><cost>77</cost></ospf></router-ospf>
        </ip></GigabitEthernet></interface>"""),
    "isis-metric": ("router isis 1 / metric 33", f"""
        <router><isis xmlns="{ns('isis')}"><isis-container><isis-proc><tag>1</tag>
        </isis-proc></isis-container></isis></router>"""),
    "prefix-list": ("ip prefix-list TIMER-TEST seq 5 permit 198.51.100.0/24", """
        <ip><prefix-lists><prefixes><name>TIMER-TEST</name><no>5</no><action>permit</action>
        <ip>198.51.100.0/24</ip></prefixes></prefix-lists></ip>"""),
    "route-map": ("route-map TIMER-TEST permit 10 / set metric 5", f"""
        <route-map><name>TIMER-TEST</name>
        <route-map-without-order-seq xmlns="{ns('route-map')}"><seq_no>10</seq_no>
        <operation>permit</operation><set><metric><values><value>5</value></values></metric></set>
        </route-map-without-order-seq></route-map>"""),
    "acl": ("ip access-list standard TIMER-TEST / permit 198.51.100.0 0.0.0.255", f"""
        <ip><access-list><standard xmlns="{ns('acl')}"><name>TIMER-TEST</name>
        <access-list-seq-rule><sequence>10</sequence><permit><std-ace>
        <ipv4-address-prefix>198.51.100.0</ipv4-address-prefix><mask>0.0.0.255</mask>
        </std-ace></permit></access-list-seq-rule></standard></access-list></ip>"""),
    "vrf": ("vrf definition TIMER-TEST / rd 65002:99", """
        <vrf><definition><name>TIMER-TEST</name><rd>65002:99</rd>
        <address-family><ipv4/></address-family></definition></vrf>"""),
    "loopback-new": ("interface Loopback99 / ip address 10.99.99.99/32", """
        <interface><Loopback><name>99</name><ip><address><primary>
        <address>10.99.99.99</address><mask>255.255.255.255</mask></primary></address></ip>
        </Loopback></interface>"""),
    "if-secondary-addr": ("interface Gi3 / ip address 198.51.100.1/30 secondary", """
        <interface><GigabitEthernet><name>3</name><ip><address><secondary>
        <address>198.51.100.1</address><mask>255.255.255.252</mask><secondary/></secondary>
        </address></ip></GigabitEthernet></interface>"""),
    "if-shutdown": ("interface Gi3 / shutdown", """
        <interface><GigabitEthernet><name>3</name><shutdown/></GigabitEthernet></interface>"""),
    "ntp": ("ntp server 192.0.2.123", f"""
        <ntp><server xmlns="{ns('ntp')}"><server-list><ip-address>192.0.2.123</ip-address>
        </server-list></server></ntp>"""),
    "logging-host": ("logging host 192.0.2.124", """
        <logging><host><ipv4-host-list><ipv4-host>192.0.2.124</ipv4-host></ipv4-host-list>
        </host></logging>"""),
    "snmp-location": ("snmp-server location timer-test", f"""
        <snmp-server><location xmlns="{ns('snmp')}">timer-test</location></snmp-server>"""),
    "username": ("username timertest privilege 1", """
        <username><name>timertest</name><privilege>1</privilege></username>"""),
    "line-vty": ("line vty 0 4 / exec-timeout 9 0", """
        <line><vty><first>0</first><last>4</last><exec-timeout><minutes>9</minutes>
        <seconds>0</seconds></exec-timeout></vty></line>"""),
    "hostname": ("hostname xe2-timer", "<hostname>xe2-timer</hostname>"),
    "banner": ("banner motd timer test", """
        <banner><motd><banner>timer test</banner></motd></banner>"""),
    "policy-map": ("class-map + policy-map TIMER-TEST", f"""
        <policy><class-map xmlns="{ns('policy')}"><name>TIMER-TEST</name>
        <prematch>match-any</prematch><match><dscp>ef</dscp></match></class-map>
        <policy-map xmlns="{ns('policy')}"><name>TIMER-TEST</name><class><name>TIMER-TEST</name>
        <action-list><action-type>bandwidth</action-type><bandwidth><percent>10</percent>
        </bandwidth></action-list></class></policy-map></policy>"""),
}
# isis-metric is completed below (kept apart: the leaf differs between releases).
CASES["isis-metric"] = ("router isis 1 / max-lsp-lifetime 1000", f"""
    <router><isis-container xmlns="{ns('isis')}"><isis><area-tag>1</area-tag>
    <max-lsp-lifetime>1000</max-lsp-lifetime></isis></isis-container></router>""")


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
    sync, the datastore lacks parts of the configuration for a while, and a reading
    taken then must not become what the test restores to."""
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


def key(element):
    first = element[0] if len(element) else None
    return (first.text or "").strip() if first is not None and not len(first) else None


def restore(before, now):
    """A <config> that puts each top-level part that differs back as it was in `before`."""
    native = etree.Element(f"{{{NATIVE}}}native")
    tags = []
    for element in list(before) + list(now):
        if element.tag not in tags:
            tags.append(element.tag)
    for tag in tags:
        was, is_ = before.findall(tag), now.findall(tag)
        if [etree.tostring(e, method="c14n") for e in was] == \
                [etree.tostring(e, method="c14n") for e in is_]:
            continue
        keyed = len(was) > 1 or len(is_) > 1
        keys = {key(e) for e in was} if keyed else ({None} if was else set())
        for element in is_:
            k = key(element) if keyed else None
            if k not in keys:
                gone = etree.SubElement(native, tag)
                gone.set(OP, "remove")
                if keyed:
                    gone.append(copy.deepcopy(element[0]))
        for element in was:
            back = copy.deepcopy(element)
            back.set(OP, "replace")
            native.append(back)
    if not len(native):
        return None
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


def run_case(device, name, timer):
    what, body = CASES[name]
    result = {"case": name, "what": what, "timer": timer}
    config = f'<config xmlns="{BASE}"><native xmlns="{NATIVE}">{body}</native></config>'
    cli_before = cli_config(device)
    with connect(device) as session:
        before = settled(session)
        try:
            with session.locked("candidate"):
                session.discard_changes()
                session.edit_config(target="candidate", config=config,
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
        applied = running(session)
        result["applied"] = delta(before, applied)
    if not result["applied"]:
        result["outcome"] = "no-change"         # the commit changed nothing we can see
    time.sleep(max(0, started + timer / 2 - time.time()))
    result["during"] = show(device, ["show netconf-yang datastores"])
    time.sleep(max(0, started + timer + 20 - time.time()))
    with connect(device) as session:
        after = running(session)
        left = delta(before, after)
        result["left_after_timer"] = left
        result["pending_after_timer"] = pending(session)
        result.setdefault("outcome", "undone" if not left else "NOT-UNDONE")
        if left:
            try:
                session.cancel_commit(persist_id=PERSIST)
                result["cancel_commit"] = "ok"
            except RPCError as error:
                result["cancel_commit"] = f"{error.tag}: {error.message}"
            now = settled(session)
            result["left_after_cancel"] = delta(before, now)
            back = restore(before, now)
            if back is not None:
                try:
                    with session.locked("candidate"):
                        session.discard_changes()
                        session.edit_config(target="candidate", config=back,
                                            error_option="rollback-on-error")
                        session.commit()
                    result["restored_by_hand"] = delta(before, settled(session)) == []
                except RPCError as error:
                    result["restored_by_hand"] = f"{error.tag}: {error.message}"
    result["cli_left"] = [line for line in difflib.unified_diff(
        cli_before, cli_config(device), lineterm="", n=0)
        if line[:1] in "+-" and line[:3] not in ("+++", "---")]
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
    args = parser.parse_args()
    if args.list:
        for name, (what, _) in CASES.items():
            print(f"{name:22} {what}")
        return
    device = json.loads(pathlib.Path(args.devices).read_text())[args.router]
    names = args.only.split(",") if args.only else list(CASES)
    out = pathlib.Path(__file__).with_name(f"results-{args.router}.json")
    results = json.loads(out.read_text()) if out.exists() else []
    version = show(device, ["show version | include Software, Version|uptime",
                            "clear logging"])
    print(version, flush=True)
    for name in names:
        print(f"--- {name}: {CASES[name][0]}", flush=True)
        try:
            result = run_case(device, name, args.timer)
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
    sys.stdout.flush()


if __name__ == "__main__":
    main()
