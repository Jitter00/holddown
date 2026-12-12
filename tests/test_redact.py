"""Secrets are taken out of what a router shows, in every form a configuration comes in."""
import json
import re

import pytest

from holddown import redact
from holddown.redact import MARK, scrub, scrub_value

M = MARK

# Each case: what the router shows, and what is left of it. Values are made up.
JUNOS_BRACES = [
    ('    encrypted-password "$6$aBcDeFgH$Xyz0123456789abcdefghij"; ## SECRET-DATA',
     f'    encrypted-password "{M}"; ## SECRET-DATA'),
    ('            authentication-key "$9$abcDEF123-xyz.456/789"; ## SECRET-DATA',
     f'            authentication-key "{M}"; ## SECRET-DATA'),
    ('        secret "$9$LbHxNb4oGjHm"; ## SECRET-DATA', f'        secret "{M}"; ## SECRET-DATA'),
    ('    pre-shared-key ascii-text "$9$Hq.5QF/AtO"; ## SECRET-DATA',
     f'    pre-shared-key ascii-text "{M}"; ## SECRET-DATA'),
    ('    authentication md5 1 key "$9$kPfQ3nCu0I"; ## SECRET-DATA',
     f'    authentication md5 1 key "{M}"; ## SECRET-DATA'),
    ('    simple-password "$9$abcdEFGH"; ## SECRET-DATA',
     f'    simple-password "{M}"; ## SECRET-DATA'),
    ('snmp {\n    community s3cr3tRO {\n        authorization read-only;\n    }\n}',
     f'snmp {{\n    community {M} {{\n        authorization read-only;\n    }}\n}}'),
    ('snmp {\n    location lab;\n    community s3cr3tRO authorization read-only;\n}',
     f'snmp {{\n    location lab;\n    community {M} authorization read-only;\n}}'),
    ('snmp {\n    v3 {\n        usm {\n            local-engine {\n                user mon {\n'
     '                    authentication-sha {\n'
     '                        authentication-key "$9$aaaaBBBBcccc"; ## SECRET-DATA\n',
     'snmp {\n    v3 {\n        usm {\n            local-engine {\n                user mon {\n'
     '                    authentication-sha {\n'
     f'                        authentication-key "{M}"; ## SECRET-DATA\n'),
    ('                    key 1 {\n'
     '                        secret "$9$abcd1234efgh"; ## SECRET-DATA',
     f'                    key 1 {{\n                        secret "{M}"; ## SECRET-DATA'),
]
JUNOS_BRACES += [
    # Whatever Junos itself marks as a secret, known to a rule or not.
    ('    some-new-statement "plainvalue"; ## SECRET-DATA',
     f'    some-new-statement "{M}"; ## SECRET-DATA'),
    ('                ssh-ed25519 "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 ops@host"; ## SECRET-DATA',
     f'                ssh-ed25519 "{M}"; ## SECRET-DATA'),
]
JUNOS_SET = [
    ('set system root-authentication encrypted-password "$6$aBcD$efghijklmnop"',
     f'set system root-authentication encrypted-password "{M}"'),
    ('set system login user ops authentication encrypted-password "$1$abcd$efghijklmnopqrstuv"',
     f'set system login user ops authentication encrypted-password "{M}"'),
    ('set protocols bgp group EBGP neighbor 10.0.1.2 authentication-key "$9$abcDEF123xyz"',
     f'set protocols bgp group EBGP neighbor 10.0.1.2 authentication-key "{M}"'),
    ('set snmp community s3cr3tRO authorization read-only',
     f'set snmp community {M} authorization read-only'),
    ('set system radius-server 10.0.0.5 secret "$9$abcdEFGHijkl"',
     f'set system radius-server 10.0.0.5 secret "{M}"'),
    ('set system tacplus-server 10.0.0.6 secret "$9$abcdEFGHijkl"',
     f'set system tacplus-server 10.0.0.6 secret "{M}"'),
    ('set security ike policy P pre-shared-key ascii-text "$9$abcdEFGHijkl"',
     f'set security ike policy P pre-shared-key ascii-text "{M}"'),
    ('set security authentication-key-chains key-chain KC key 1 secret "$9$abcdEFGHijkl"',
     f'set security authentication-key-chains key-chain KC key 1 secret "{M}"'),
    ('set protocols ospf area 0 interface ge-0/0/0.0 authentication md5 1 key "$9$abcdEFGH"',
     f'set protocols ospf area 0 interface ge-0/0/0.0 authentication md5 1 key "{M}"'),
    ('set snmp v3 usm local-engine user mon privacy-aes128 privacy-key "$9$abcdEFGHijkl"',
     f'set snmp v3 usm local-engine user mon privacy-aes128 privacy-key "{M}"'),
]
JUNOS_DIFF = [
    ('[edit system login user ops authentication]\n'
     '-    encrypted-password "$6$old0$aaaaaaaaaaaaaaaa"; ## SECRET-DATA\n'
     '+    encrypted-password "$6$new0$bbbbbbbbbbbbbbbb"; ## SECRET-DATA',
     '[edit system login user ops authentication]\n'
     f'-    encrypted-password "{M}"; ## SECRET-DATA\n'
     f'+    encrypted-password "{M}"; ## SECRET-DATA'),
    ('[edit snmp]\n+   community s3cr3tRO {\n+       authorization read-only;\n+   }',
     f'[edit snmp]\n+   community {M} {{\n+       authorization read-only;\n+   }}'),
    ('[edit snmp]\n-   community 0ldOne;', f'[edit snmp]\n-   community {M};'),
]
JUNOS_XML = [
    ('<encrypted-password>$6$aBcD$efghijklmnop</encrypted-password>',
     f'<encrypted-password>{M}</encrypted-password>'),
    ('<authentication-key>$9$abcDEF123xyz</authentication-key>',
     f'<authentication-key>{M}</authentication-key>'),
    ('<snmp>\n  <community>\n    <name>s3cr3tRO</name>\n'
     '    <authorization>read-only</authorization>\n  </community>\n</snmp>',
     f'<snmp>\n  <community>\n    <name>{M}</name>\n'
     '    <authorization>read-only</authorization>\n  </community>\n</snmp>'),
    ('<radius-server><name>10.0.0.5</name><secret>$9$abcdEFGHijkl</secret></radius-server>',
     f'<radius-server><name>10.0.0.5</name><secret>{M}</secret></radius-server>'),
]
JUNOS_JSON = [
    ('"encrypted-password" : [\n  {\n    "data" : "$6$aBcD$efghijklmnop"\n  }\n]',
     f'"encrypted-password" : [\n  {{\n    "data" : "{M}"\n  }}\n]'),
    ('{"snmp": [{"community": [{"name": {"data": "s3cr3tRO"}, '
     '"authorization": {"data": "read-only"}}, {"name": {"data": "0ther"}}]}]}',
     f'{{"snmp": [{{"community": [{{"name": {{"data": "{M}"}}, '
     f'"authorization": {{"data": "read-only"}}}}, {{"name": {{"data": "{M}"}}}}]}}]}}'),
    ('{"snmp": {"community": [{"name": "s3cr3tRO", "authorization": "read-only"}]}}',
     f'{{"snmp": {{"community": [{{"name": "{M}", "authorization": "read-only"}}]}}}}'),
]
IOS = [
    ("enable secret 9 $9$abcdefghij$KLMNOPQRSTUVWXYZ0123456789", f"enable secret 9 {M}"),
    ("enable secret 5 $1$abcd$efghijklmnopqrstuv", f"enable secret 5 {M}"),
    ("enable secret level 5 0 plainvalue", f"enable secret level 5 0 {M}"),
    ("enable password 7 0822455D0A16", f"enable password 7 {M}"),
    ("enable password plainvalue", f"enable password {M}"),
    ("enable password 12345678", f"enable password {M}"),
    ("username ops password 0 123456", f"username ops password 0 {M}"),
    ("username holddown privilege 15 secret 9 $9$abcdefghij$KLMNOPQRSTUV",
     f"username holddown privilege 15 secret 9 {M}"),
    ("username ops password 7 0822455D0A16", f"username ops password 7 {M}"),
    ("username ops password 0 plainvalue", f"username ops password 0 {M}"),
    ("username ops secret plainvalue", f"username ops secret {M}"),
    (" password 7 0822455D0A16", f" password 7 {M}"),
    (" neighbor 10.0.1.2 password 7 0822455D0A16", f" neighbor 10.0.1.2 password 7 {M}"),
    (" neighbor 10.0.1.2 password plainvalue", f" neighbor 10.0.1.2 password {M}"),
    (" key-string 7 0822455D0A16", f" key-string 7 {M}"),
    (" key-string plainvalue", f" key-string {M}"),
    ("tacacs-server key 7 0822455D0A16", f"tacacs-server key 7 {M}"),
    ("tacacs-server host 10.0.0.6 key plainvalue", f"tacacs-server host 10.0.0.6 key {M}"),
    ("radius-server key plainvalue", f"radius-server key {M}"),
    ("radius-server host 10.0.0.5 auth-port 1812 key 7 0822455D0A16",
     f"radius-server host 10.0.0.5 auth-port 1812 key 7 {M}"),
    ("tacacs server T1\n address ipv4 10.0.0.6\n key 7 0822455D0A16",
     f"tacacs server T1\n address ipv4 10.0.0.6\n key 7 {M}"),
    ("radius server R1\n key plainvalue", f"radius server R1\n key {M}"),
    ("snmp-server community s3cr3tRO RO", f"snmp-server community {M} RO"),
    ("snmp-server community s3cr3tRW view V RW 10", f"snmp-server community {M} view V RW 10"),
    ("snmp-server host 10.0.0.9 version 2c s3cr3tRO", f"snmp-server host 10.0.0.9 version 2c {M}"),
    ("snmp-server host 10.0.0.9 s3cr3tRO", f"snmp-server host 10.0.0.9 {M}"),
    ("snmp-server host 10.0.0.9 vrf Mgmt traps version 2c s3cr3tRO bgp",
     f"snmp-server host 10.0.0.9 vrf Mgmt traps version 2c {M} bgp"),
    (" ip ospf authentication-key 7 0822455D0A16", f" ip ospf authentication-key 7 {M}"),
    (" ip ospf message-digest-key 1 md5 7 0822455D0A16",
     f" ip ospf message-digest-key 1 md5 7 {M}"),
    (" ip ospf message-digest-key 1 md5 plainvalue", f" ip ospf message-digest-key 1 md5 {M}"),
    (" standby 1 authentication md5 key-string 7 0822455D0A16",
     f" standby 1 authentication md5 key-string 7 {M}"),
    (" standby 1 authentication plainval", f" standby 1 authentication {M}"),
    (" vrrp 1 authentication text plainval", f" vrrp 1 authentication text {M}"),
    (" ip nhrp authentication plainval", f" ip nhrp authentication {M}"),
    ("crypto isakmp key plainvalue address 192.0.2.1",
     f"crypto isakmp key {M} address 192.0.2.1"),
    ("crypto isakmp key 6 ABCDEFabcdef address 192.0.2.1",
     f"crypto isakmp key 6 {M} address 192.0.2.1"),
    (" pre-shared-key address 192.0.2.1 key plainvalue",
     f" pre-shared-key address 192.0.2.1 key {M}"),
    (" pre-shared-key local plainvalue", f" pre-shared-key local {M}"),
    ("ntp authentication-key 1 md5 0822455D0A16 7", f"ntp authentication-key 1 md5 {M} 7"),
    (" ppp chap password 7 0822455D0A16", f" ppp chap password 7 {M}"),
    (" ppp pap sent-username u1 password 7 0822455D0A16",
     f" ppp pap sent-username u1 password 7 {M}"),
    (" isis password plainvalue", f" isis password {M}"),
    (" domain-password plainvalue", f" domain-password {M}"),
    ("mpls ldp neighbor 10.0.0.2 password 7 0822455D0A16",
     f"mpls ldp neighbor 10.0.0.2 password 7 {M}"),
    ("key config-key password-encrypt plainmaster", f"key config-key password-encrypt {M}"),
    (" wpa-psk ascii 0 plainvalue", f" wpa-psk ascii 0 {M}"),
    ('username ops password 0 "two words"', f'username ops password 0 "{M}"'),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nAAAA\n-----END RSA PRIVATE KEY-----", M),
    # A show command, not the configuration.
    ("Community name: s3cr3tRO\nCommunity Index: cisco0",
     f"Community name: {M}\nCommunity Index: cisco0"),
    ('Key-chain KC:\n    key 1 -- text "plainvalue"', f'Key-chain KC:\n    key 1 -- text "{M}"'),
    # The change list of Holddown's IOS server.
    ("- username holddown privilege 15 secret 9 $9$abc$defghijk",
     f"- username holddown privilege 15 secret 9 {M}"),
    ("+ router bgp 65001 / neighbor 10.0.1.2 password plainvalue",
     f"+ router bgp 65001 / neighbor 10.0.1.2 password {M}"),
]
IOSXE_NATIVE = [
    ("- username[holddown] secret secret = $9$abc$defghijk",
     f"- username[holddown] secret secret = {M}"),
    ("+ enable secret secret = plainvalue", f"+ enable secret secret = {M}"),
    ("+ router bgp[65001] neighbor[10.0.1.2] password text = 0822455D0A16",
     f"+ router bgp[65001] neighbor[10.0.1.2] password text = {M}"),
    ("<username><name>holddown</name><privilege>15</privilege><secret><encryption>9"
     "</encryption><secret>$9$abc$defghijklmn</secret></secret></username>",
     "<username><name>holddown</name><privilege>15</privilege><secret><encryption>9"
     f"</encryption><secret>{M}</secret></secret></username>"),
    ("<neighbor><id>10.0.1.2</id><password><enctype>7</enctype><text>0822455D0A16</text>"
     "</password></neighbor>",
     f"<neighbor><id>10.0.1.2</id><password><enctype>7</enctype><text>{M}</text>"
     "</password></neighbor>"),
    ("<enable><password><secret>plainvalue</secret></password></enable>",
     f"<enable><password><secret>{M}</secret></password></enable>"),
    ('<snmp-server><community xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-snmp">'
     "<name>s3cr3tRO</name><RO/></community></snmp-server>",
     '<snmp-server><community xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-snmp">'
     f"<name>{M}</name><RO/></community></snmp-server>"),
    ("<tacacs><server><name>T1</name><key><encryption>7</encryption><key>0822455D0A16</key>"
     "</key></server></tacacs>",
     "<tacacs><server><name>T1</name><key><encryption>7</encryption>"
     f"<key>{M}</key></key></server></tacacs>"),
    ("<key-string><encryption>7</encryption><key>0822455D0A16</key></key-string>",
     f"<key-string><encryption>7</encryption><key>{M}</key></key-string>"),
    ("<message-digest-key><id>1</id><md5><auth-type>7</auth-type>"
     "<auth-key>0822455D0A16</auth-key></md5></message-digest-key>",
     "<message-digest-key><id>1</id><md5><auth-type>7</auth-type>"
     f"<auth-key>{M}</auth-key></md5></message-digest-key>"),
]
IOSXR = [
    ("username holddown\n group root-lr\n secret 10 $6$abcdefgh$ijklmnopqrstuvwxyz012345\n!",
     f"username holddown\n group root-lr\n secret 10 {M}\n!"),
    (" secret 5 $1$abcd$efghijklmnopqrstuv", f" secret 5 {M}"),
    ("  password encrypted 0822455D0A16", f"  password encrypted {M}"),
    ("  password clear plainvalue", f"  password clear {M}"),
    ("   authentication-key encrypted 0822455D0A16", f"   authentication-key encrypted {M}"),
    ("   message-digest-key 1 md5 encrypted 0822455D0A16",
     f"   message-digest-key 1 md5 encrypted {M}"),
    ("  key-string password 0822455D0A16", f"  key-string password {M}"),
    ("  hello-password hmac-md5 encrypted 0822455D0A16",
     f"  hello-password hmac-md5 encrypted {M}"),
    (" lsp-password hmac-md5 clear plainvalue", f" lsp-password hmac-md5 clear {M}"),
    ("snmp-server community s3cr3tRO RO SystemOwner", f"snmp-server community {M} RO SystemOwner"),
    ("snmp-server host 10.0.0.9 traps version 2c s3cr3tRO",
     f"snmp-server host 10.0.0.9 traps version 2c {M}"),
    ("tacacs-server host 10.0.0.6 port 49\n key 7 0822455D0A16",
     f"tacacs-server host 10.0.0.6 port 49\n key 7 {M}"),
    ("+ aaa usernames username[holddown] secret type10 secret10 = $6$abcd$efghijklmnopq",
     f"+ aaa usernames username[holddown] secret type10 secret10 = {M}"),
    ("<secret><type>type10</type><secret10>$6$abcd$efghijklmnopq</secret10></secret>",
     f"<secret><type>type10</type><secret10>{M}</secret10></secret>"),
    ("<snmp-server><communities><community><community-name>s3cr3tRO</community-name>"
     "<ro/></community></communities></snmp-server>",
     f"<snmp-server><communities><community><community-name>{M}</community-name>"
     "<ro/></community></communities></snmp-server>"),
    ("<neighbor><neighbor-address>10.0.1.2</neighbor-address><password>"
     "<encrypted>0822455D0A16</encrypted></password></neighbor>",
     "<neighbor><neighbor-address>10.0.1.2</neighbor-address><password>"
     f"<encrypted>{M}</encrypted></password></neighbor>"),
]
EOS = [
    ("username admin privilege 15 role network-admin secret sha512 $6$abcdefgh$ijklmnopqrstuvwx",
     f"username admin privilege 15 role network-admin secret sha512 {M}"),
    ("username ops secret 0 plainvalue", f"username ops secret 0 {M}"),
    ("enable password sha512 $6$abcdefgh$ijklmnopqrstuvwx", f"enable password sha512 {M}"),
    ("aaa root secret sha512 $6$abcdefgh$ijklmnopqrstuvwx", f"aaa root secret sha512 {M}"),
    ("   neighbor 10.0.1.2 password 7 aBcDeFgHiJkLmNoP==", f"   neighbor 10.0.1.2 password 7 {M}"),
    ("snmp-server community s3cr3tRO ro", f"snmp-server community {M} ro"),
    ("snmp-server user mon grp v3 localized f5717f auth sha 0123abcd priv aes 4567ef01",
     f"snmp-server user mon grp v3 localized f5717f auth sha {M} priv aes {M}"),
    ("snmp-server user mon grp v3 auth sha256 plainauth priv aes 128 plainpriv",
     f"snmp-server user mon grp v3 auth sha256 {M} priv aes 128 {M}"),
    ("tacacs-server key 7 aBcDeFgHiJkL", f"tacacs-server key 7 {M}"),
    ("radius-server host 10.0.0.5 key 7 aBcDeFgHiJkL", f"radius-server host 10.0.0.5 key 7 {M}"),
    ("ntp authentication-key 1 sha1 7 aBcDeFgHiJkL", f"ntp authentication-key 1 sha1 7 {M}"),
    ("   ip ospf authentication-key 7 aBcDeFgHiJkL", f"   ip ospf authentication-key 7 {M}"),
    ("   ip ospf message-digest-key 1 md5 7 aBcDeFgHiJkL",
     f"   ip ospf message-digest-key 1 md5 7 {M}"),
    ("   isis authentication key 7 aBcDeFgHiJkL", f"   isis authentication key 7 {M}"),
    ("mac security\n   profile P\n      key 0123abcd 7 aBcDeFgHiJkL",
     f"mac security\n   profile P\n      key 0123abcd 7 {M}"),
    # The change list and the configuration as OpenConfig.
    ("- system aaa authentication users user[holddown] config password-hashed = "
     "$6$fpjr3ZIWAauJRf/d$q..In01",
     f"- system aaa authentication users user[holddown] config password-hashed = {M}"),
    ("<user><username>holddown</username><config><username>holddown</username>"
     "<password-hashed>$6$fpjr3ZIWAauJRf/d$q..In01</password-hashed></config></user>",
     "<user><username>holddown</username><config><username>holddown</username>"
     f"<password-hashed>{M}</password-hashed></config></user>"),
    ("<neighbor><neighbor-address>10.0.1.2</neighbor-address><config>"
     "<auth-password>aBcDeFgHiJkL</auth-password></config></neighbor>",
     "<neighbor><neighbor-address>10.0.1.2</neighbor-address><config>"
     f"<auth-password>{M}</auth-password></config></neighbor>"),
]
SRLINUX = [
    ('            password "$y$j9T$abcdefghij$KLMNOPQRSTUVWXYZ0123456789abcdefg"',
     f'            password "{M}"'),
    ('            password $6$abcdefgh$ijklmnopqrstuvwx', f'            password {M}'),
    ('                    authentication-key $aes1$ABCDabcd1234==$EFGHefgh5678=',
     f'                    authentication-key {M}'),
    ('            key $aes1$ABCDabcd1234==$EFGHefgh5678=', f'            key {M}'),
    ('    snmp {\n        community s3cr3tRO {\n        }\n    }',
     f'    snmp {{\n        community {M} {{\n        }}\n    }}'),
    ('set / system aaa authentication admin-user password $y$j9T$abcdefghij$KLMNOPQRSTU',
     f'set / system aaa authentication admin-user password {M}'),
    ('set / system snmp community s3cr3tRO', f'set / system snmp community {M}'),
    ('delete / system aaa authentication admin-user password "$y$j9T$abcdefghij$KLMNOPQ"',
     f'delete / system aaa authentication admin-user password "{M}"'),
    ('{\n  "admin-user": {\n    "password": "$y$j9T$abcdefghij$KLMNOPQRSTU"\n  }\n}',
     f'{{\n  "admin-user": {{\n    "password": "{M}"\n  }}\n}}'),
    ('{"keychain": [{"name": "KC", "key": [{"index": 1, "authentication-key": '
     '"$aes1$ABCDabcd1234==$EFGHefgh5678="}]}]}',
     '{"keychain": [{"name": "KC", "key": [{"index": 1, "authentication-key": '
     f'"{M}"}}]}}]}}'),
    ('{"srl_nokia-snmp:snmp": {"community": [{"name": "s3cr3tRO"}]}}',
     f'{{"srl_nokia-snmp:snmp": {{"community": [{{"name": "{M}"}}]}}}}'),
]
FORMS = {"junos braces": JUNOS_BRACES, "junos set": JUNOS_SET, "junos diff": JUNOS_DIFF,
         "junos xml": JUNOS_XML, "junos json": JUNOS_JSON, "ios": IOS,
         "iosxe native": IOSXE_NATIVE, "iosxr": IOSXR, "eos": EOS, "srlinux": SRLINUX}
CASES = [pytest.param(shown, left, id=f"{form}-{index}")
         for form, cases in FORMS.items() for index, (shown, left) in enumerate(cases)]


@pytest.mark.parametrize("shown, left", CASES)
def test_a_secret_is_replaced_and_the_rest_of_the_line_is_kept(shown, left):
    text, count = scrub(shown)
    assert text == left
    assert count == left.count(M)


@pytest.mark.parametrize("shown, left", CASES)
def test_what_was_redacted_stays_as_it_is_when_it_is_read_again(shown, left):
    assert scrub(left) == (left, 0)


@pytest.mark.parametrize("shown, left", CASES)
def test_a_secret_inside_a_longer_reply_is_found_too(shown, left):
    """A reply holds more than one line: the batch tool's headers, a prompt, other lines."""
    before, after = "=== r1 ===\nhostname r1\n", "\ninterface Loopback0\n description x\n"
    assert scrub(before + shown + after)[0] == before + left + after


UNTOUCHED = [
    # BGP communities are not SNMP's.
    "set policy-options community CUST members 65000:100",
    "policy-options {\n    community CUST members 65000:100;\n}",
    "            then {\n                community add CUST;\n            }",
    " set community 65000:100 additive",
    "ip community-list standard CUST permit 65000:100",
    " neighbor 10.0.1.2 send-community both",
    "ip bgp-community new-format",
    "   community-set CUST\n  65000:100\nend-set",
    # Words that look like the ones that take a secret.
    "service password-encryption",
    "no service password-encryption",
    "password encryption aes",
    "aaa authentication password-prompt Password:",
    "service password-recovery",
    " authentication mode md5",
    " authentication key-chain KC",
    " ip ospf authentication message-digest",
    "key chain KC\n key 1\n  cryptographic-algorithm hmac-sha-256",
    "crypto key generate rsa modulus 2048",
    "set security authentication-key-chains key-chain KC key 1 start-time 2026-1-1.00:00:00",
    "set system login class ops permissions [ configure secret secret-control view ]",
    "    class ops {\n        permissions [ secret view ];\n    }",
    "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1",
    " ip ospf message-digest-key 1",
    "snmp-server location rack 12",
    "snmp-server contact noc@example.net",
    "snmp-server host 10.0.0.9 version 3 priv monitor",
    "snmp-server enable traps bgp",
    "set snmp location lab",
    "set snmp trap-group TG targets 10.0.0.9",
    'set system login user ops authentication ssh-rsa "ssh-rsa AAAAB3NzaC1yc2E ops@host"',
    "username ops nopassword",
    "username ops privilege 15",
    # SR Linux: a list of words, and the settings of the password rules.
    "/ system ssh-server mgmt allowed-authentication-types [ publickey password keyboard ]",
    "    allowed-authentication-types [\n        publickey\n        password\n    ]",
    "/ system aaa authentication password complexity-rules minimum-length 8",
    "/ system aaa authentication password aging 0",
    "/ system aaa authentication password change-on-first-login false",
    "/ system aaa authentication password lockout-policy attempts 0",
    "                password {\n                    history 0\n                }",
    # EOS: how a password is asked for, not one.
    '<password-mode xmlns="http://arista.com/yang/openconfig/system/augments">true'
    "</password-mode>",
    "<password-hashed/>",
    # Ordinary output.
    "Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
    "10.0.1.2        4 65002     120     118       14    0    0 01:02:03        5",
    "interface GigabitEthernet2\n description to xe2 $uplink$\n"
    " ip address 10.0.1.1 255.255.255.252",
    'set policy-options as-path CUST "^65000$"',
    "ip as-path access-list 10 permit ^65000$",
    "<interface><name>ge-0/0/0</name><description>to-vsrx2</description></interface>",
    '{"interface": [{"name": "ethernet-1/1", "description": "to srl2"}]}',
    "<key><id>1</id></key>",
    "srl1, srl2",
    "",
]


@pytest.mark.parametrize("shown", UNTOUCHED)
def test_what_is_not_a_secret_is_left_alone(shown):
    assert scrub(shown) == (shown, 0)


def test_a_whole_configuration_keeps_its_lines_and_loses_its_secrets():
    secrets = ["$9$abcdefghij$KLMNOPQRSTUVWXYZ", "0822455D0A16", "s3cr3tRO", "plainkey",
               "104D000A0618"]
    config = f"""\
hostname xe1
service password-encryption
enable secret 9 {secrets[0]}
username holddown privilege 15 secret 9 {secrets[0]}
interface GigabitEthernet2
 description to xe2
 ip address 10.0.1.1 255.255.255.252
 ip ospf message-digest-key 1 md5 7 {secrets[1]}
router bgp 65001
 neighbor 10.0.1.2 remote-as 65002
 neighbor 10.0.1.2 password 7 {secrets[4]}
 neighbor 10.0.1.2 send-community both
snmp-server community {secrets[2]} RO
tacacs server T1
 address ipv4 10.0.0.6
 key {secrets[3]}
line vty 0 4
 password 7 {secrets[1]}
 transport input ssh
end"""
    text, count = scrub(config)
    assert count == 7
    assert not any(secret in text for secret in secrets)
    assert len(text.splitlines()) == len(config.splitlines())
    for line in ("hostname xe1", " neighbor 10.0.1.2 remote-as 65002", " transport input ssh",
                 " neighbor 10.0.1.2 send-community both", "service password-encryption"):
        assert line in text.splitlines()


def test_xml_and_json_are_still_what_they_were():
    import xml.etree.ElementTree as ET
    xml = ("<configuration><system><login><user><name>ops</name><authentication>"
           "<encrypted-password>$6$aBcD$efghijklmnop</encrypted-password></authentication>"
           "</user></login></system><snmp><community><name>s3cr3tRO</name></community></snmp>"
           "</configuration>")
    root = ET.fromstring(scrub(xml)[0])
    assert root.findtext(".//encrypted-password") == M
    assert root.findtext("./snmp/community/name") == M
    assert root.findtext(".//user/name") == "ops"
    doc = {"system": {"login": {"user": [{"name": "ops", "authentication": {
        "encrypted-password": "$6$aBcD$efghijklmnop"}}]}}, "snmp": {"community": [
            {"name": "s3cr3tRO"}]}, "note": 'a "quoted" word, and a \\ backslash'}
    for text in (json.dumps(doc), json.dumps(doc, indent=2)):
        back = json.loads(scrub(text)[0])
        assert back["system"]["login"]["user"][0] == {
            "name": "ops", "authentication": {"encrypted-password": M}}
        assert back["snmp"]["community"] == [{"name": M}]
        assert back["note"] == doc["note"]


def test_a_configuration_inside_a_json_string_is_read_line_by_line():
    """A server that answers in JSON gives the configuration as one string, with its line
    ends escaped."""
    config = ("hostname xe1\nenable password plainvalue\nsnmp-server community s3cr3tRO RO\n"
              "line vty 0 4\n password 7 0822455D0A16\n"
              'username ops password 0 "two words"\ntacacs server T1\n key plainkey')
    for text in (json.dumps({"result": config}), json.dumps({"result": config}, indent=2),
                 json.dumps([config, {"more": config}])):
        out, count = scrub(text)
        assert count == 5 * text.count("hostname")
        for secret in ("plainvalue", "s3cr3tRO", "0822455D0A16", "two words", "plainkey"):
            assert secret not in out
        back = json.loads(out)
        back = back["result"] if isinstance(back, dict) else back[0]
        assert back.splitlines()[0] == "hostname xe1" and back.splitlines()[3] == "line vty 0 4"
        assert back.splitlines()[-1] == f" key {M}"


def test_structured_content_is_redacted_by_its_names_and_its_strings():
    value = {
        "result": "enable secret 9 $9$abcdefghij$KLMNOPQRSTUV\nhostname xe1",
        "users": [{"name": "ops", "password": "plainvalue", "level": 15},
                  {"name": "adm", "secret": {"encryption": "9", "secret": "$9$abcd$efghijkl"}}],
        "snmp": {"community": [{"name": "s3cr3tRO", "authorization": "read-only"}],
                 "location": "lab"},
        "policy": {"community": [{"name": "CUST"}]},
        "count": 3, "up": True, "nothing": None,
    }
    out, count = scrub_value(value)
    assert out == {
        "result": f"enable secret 9 {M}\nhostname xe1",
        "users": [{"name": "ops", "password": M, "level": 15},
                  {"name": "adm", "secret": {"encryption": "9", "secret": M}}],
        "snmp": {"community": [{"name": M, "authorization": "read-only"}], "location": "lab"},
        "policy": {"community": [{"name": "CUST"}]},
        "count": 3, "up": True, "nothing": None,
    }
    assert count == 4
    assert scrub_value(out) == (out, 0)


def test_a_sites_own_patterns_are_redacted_as_well():
    also = [re.compile(r"license key (\S+)"), re.compile(r"TOKEN-[0-9a-f]+")]
    assert scrub("license key ABCD-1234 active\nuse TOKEN-00ff now", also) == (
        f"license key {M} active\nuse {M} now", 2)


def test_the_policy_says_whether_and_what_else():
    on = redact.load(None)
    assert on.text("enable password plainvalue") == f"enable password {M}"
    assert on.counted("hostname r1") == ("hostname r1", 0)
    off = redact.load({"secrets": False})
    assert off.text("enable password plainvalue") == "enable password plainvalue"
    assert off.value({"password": "x"}) == ({"password": "x"}, 0)
    more = redact.load({"also": [r"license key (\S+)"]})
    assert more.text("license key ABCD") == f"license key {M}"
    for bad in ({"secrets": "yes"}, {"also": "x"}, {"also": ["("]}, {"other": 1}, []):
        with pytest.raises(ValueError):
            redact.load(bad)


@pytest.mark.parametrize("shown,names", [
    # `show configuration snmp` starts inside the SNMP part: no `snmp {` above.
    ("community hd-ro {\n    authorization read-only;\n}\n", ["hd-ro"]),
    ("community hd-ro;\n", ["hd-ro"]),
    ("community one {\n    clients {\n        10.0.0.0/8;\n    }\n}\n"
     "community two {\n    authorization read-write;\n}\n", ["one", "two"]),
    ("+  community hd-ro {\n+      authorization read-only;\n+  }\n", ["hd-ro"]),
])
def test_a_community_shown_without_its_snmp_block_is_still_redacted(shown, names):
    text, count = scrub(shown)
    assert count == len(names) and not any(name in text for name in names)


@pytest.mark.parametrize("shown", [
    # `show configuration policy-options`: a BGP community, with its members, is no secret.
    "community EXPORT {\n    members 65001:100;\n}\n",
    "community EXPORT {\n    members [ 65001:100 65001:200 ];\n}\n",
    "policy-options {\n    community EXPORT {\n        members 65001:100;\n    }\n}\n",
])
def test_a_bgp_community_is_left_alone(shown):
    assert scrub(shown) == (shown, 0)
