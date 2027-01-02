# Changelog

## [0.67.1](https://github.com/Jitter00/holddown/compare/v0.67.0...v0.67.1) (2027-01-02)


### Bug fixes

* a bastion whose clock differs from the database's commits nothing ([#176](https://github.com/Jitter00/holddown/issues/176)) ([38789de](https://github.com/Jitter00/holddown/commit/38789deabd788ec808306c4c18a39e31c4b3edd0))

## [0.67.0](https://github.com/Jitter00/holddown/compare/v0.66.0...v0.67.0) (2027-01-02)


### Features

* the audit log holds what each commit changed ([#174](https://github.com/Jitter00/holddown/issues/174)) ([cb2d265](https://github.com/Jitter00/holddown/commit/cb2d265ec69a32cecb9692045f6974d8815dcc96))

## [0.66.0](https://github.com/Jitter00/holddown/compare/v0.65.0...v0.66.0) (2027-01-02)


### Features

* two bastions keep their state in one PostgreSQL database ([#172](https://github.com/Jitter00/holddown/issues/172)) ([d1c8c97](https://github.com/Jitter00/holddown/commit/d1c8c9785aa4f1a759d47d5e4990be89567a2629))

## [0.65.0](https://github.com/Jitter00/holddown/compare/v0.64.2...v0.65.0) (2027-01-01)


### Features

* the junos adapter reads the router's XML comparison ([#169](https://github.com/Jitter00/holddown/issues/169)) ([6f99941](https://github.com/Jitter00/holddown/commit/6f99941f4722d22fb42db5c1ebb00913295ddd23))

## [0.64.2](https://github.com/Jitter00/holddown/compare/v0.64.1...v0.64.2) (2026-12-31)


### Bug fixes

* a confirm on Junos 20.4 needs no setting in the device list ([#167](https://github.com/Jitter00/holddown/issues/167)) ([d8c07af](https://github.com/Jitter00/holddown/commit/d8c07af3a1fceaea2443cc04a52d61532b4069fc))

## [0.64.1](https://github.com/Jitter00/holddown/compare/v0.64.0...v0.64.1) (2026-12-31)


### Bug fixes

* a network's servers start on a bastion ([#165](https://github.com/Jitter00/holddown/issues/165)) ([c602fe5](https://github.com/Jitter00/holddown/commit/c602fe5a4680471b82917a167b0e4f42d7b97431))

## [0.64.0](https://github.com/Jitter00/holddown/compare/v0.63.0...v0.64.0) (2026-12-31)


### Features

* refuse a change where the source of truth names another platform ([#163](https://github.com/Jitter00/holddown/issues/163)) ([e1805df](https://github.com/Jitter00/holddown/commit/e1805df0fd2add96740a78ffe7ecffcadcdbf900))


### Bug fixes

* init on a bastion names the installer and setup-agent.sh ([e1805df](https://github.com/Jitter00/holddown/commit/e1805df0fd2add96740a78ffe7ecffcadcdbf900))

## [0.63.0](https://github.com/Jitter00/holddown/compare/v0.62.0...v0.63.0) (2026-12-31)


### Features

* init finds a network's routers and servers ([#161](https://github.com/Jitter00/holddown/issues/161)) ([23355b4](https://github.com/Jitter00/holddown/commit/23355b4fd1ad8dc969441fc407f1b0b648c95f99))

## [0.62.0](https://github.com/Jitter00/holddown/compare/v0.61.0...v0.62.0) (2026-12-31)


### Features

* one proxy for every server of a network ([#159](https://github.com/Jitter00/holddown/issues/159)) ([47a43ce](https://github.com/Jitter00/holddown/commit/47a43ce485b45fd5cde1c1c890119a81fc6bea16))

## [0.61.0](https://github.com/Jitter00/holddown/compare/v0.60.0...v0.61.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* routers labelled lab now get the full rules, and env: tags are not read. The production: section is now commits: (the old name is still read). The JSON for a reason_validator has no label.

### Features

* one rule for every router ([#157](https://github.com/Jitter00/holddown/issues/157)) ([93c2bb7](https://github.com/Jitter00/holddown/commit/93c2bb7c028fac79f7d02342d27903a2643e9b9b))

## [0.60.0](https://github.com/Jitter00/holddown/compare/v0.59.0...v0.60.0) (2026-12-31)


### Features

* a folder per network, with records of its own ([#155](https://github.com/Jitter00/holddown/issues/155)) ([4b60326](https://github.com/Jitter00/holddown/commit/4b603264fbf67e34b19538d6f2fb209722e240a8))

## [0.59.0](https://github.com/Jitter00/holddown/compare/v0.58.0...v0.59.0) (2026-12-30)


### Features

* read LLDP and CDP neighbours on Cisco routers ([#152](https://github.com/Jitter00/holddown/issues/152)) ([4f9fc41](https://github.com/Jitter00/holddown/commit/4f9fc419ba12b3f06d56d43eccd51bdf2743d206))

## [0.58.0](https://github.com/Jitter00/holddown/compare/v0.57.0...v0.58.0) (2026-12-30)


### Features

* reserve, retire and correct records in NetBox or Nautobot with an approval ([#149](https://github.com/Jitter00/holddown/issues/149)) ([36e81b6](https://github.com/Jitter00/holddown/commit/36e81b610bac9156a0925edf615dcd92c7d6eb27))

## [0.57.0](https://github.com/Jitter00/holddown/compare/v0.56.0...v0.57.0) (2026-12-30)


### Features

* a planned link is set live in NetBox or Nautobot after the confirm ([#147](https://github.com/Jitter00/holddown/issues/147)) ([0649a1e](https://github.com/Jitter00/holddown/commit/0649a1e2cdc87084f193cdc9fc2db01a0fda92ce))

## [0.56.0](https://github.com/Jitter00/holddown/compare/v0.55.0...v0.56.0) (2026-12-30)


### Features

* a change is judged on what NetBox or Nautobot says at its commit ([#145](https://github.com/Jitter00/holddown/issues/145)) ([f174073](https://github.com/Jitter00/holddown/commit/f174073fe9410c76cf64e3b60b9033b753457155))

## [0.55.0](https://github.com/Jitter00/holddown/compare/v0.54.0...v0.55.0) (2026-12-30)


### Features

* write how each change ended to NetBox or Nautobot, and ignore inactive links ([#143](https://github.com/Jitter00/holddown/issues/143)) ([6ca94af](https://github.com/Jitter00/holddown/commit/6ca94afc12f7b6bf0f2a4eee6084f421bca758db))

## [0.54.0](https://github.com/Jitter00/holddown/compare/v0.53.1...v0.54.0) (2026-12-30)


### Features

* IOS XE rollbacks are the router's own, and need a recent release ([#140](https://github.com/Jitter00/holddown/issues/140)) ([6e97f7a](https://github.com/Jitter00/holddown/commit/6e97f7aa8e16b12e9a86933e00a174b139b2a79a))

## [0.53.1](https://github.com/Jitter00/holddown/compare/v0.53.0...v0.53.1) (2026-12-29)


### Bug fixes

* an IOS XE rollback no longer deletes configuration the change did not touch ([#138](https://github.com/Jitter00/holddown/issues/138)) ([ea037cf](https://github.com/Jitter00/holddown/commit/ea037cf8865cdadd699df21afba1c7a3689bdfaf))

## [0.53.0](https://github.com/Jitter00/holddown/compare/v0.52.0...v0.53.0) (2026-12-29)


### Features

* a person is told whenever a change fails ([#136](https://github.com/Jitter00/holddown/issues/136)) ([5772ca9](https://github.com/Jitter00/holddown/commit/5772ca94fb7c7bba5a77992f438e2426e6da3a8c))

## [0.52.0](https://github.com/Jitter00/holddown/compare/v0.51.0...v0.52.0) (2026-12-28)


### Features

* an adapter and a built-in MCP server for Cisco NX-OS ([#134](https://github.com/Jitter00/holddown/issues/134)) ([f94cdfd](https://github.com/Jitter00/holddown/commit/f94cdfd4e4476ba72d6d93a1edd04c56b541f2d2))

## [0.51.0](https://github.com/Jitter00/holddown/compare/v0.50.0...v0.51.0) (2026-12-23)


### Features

* on Junos, where a filter is applied and what it matches on is a lockout ([#131](https://github.com/Jitter00/holddown/issues/131)) ([bf8c3e9](https://github.com/Jitter00/holddown/commit/bf8c3e9a2c2a359ceb35ed91809f4618629fc73b))

## [0.50.0](https://github.com/Jitter00/holddown/compare/v0.49.0...v0.50.0) (2026-12-23)


### Features

* a limit on an agent's open approval requests, and no control characters to the approver's terminal ([#129](https://github.com/Jitter00/holddown/issues/129)) ([6889c83](https://github.com/Jitter00/holddown/commit/6889c83c826d6bb5dfbac1c8cb971350f6d6d2cd))

## [0.49.0](https://github.com/Jitter00/holddown/compare/v0.48.0...v0.49.0) (2026-12-17)


### Features

* the CLI shows a request with the same fields as Slack, and when it lapses ([#127](https://github.com/Jitter00/holddown/issues/127)) ([bb65202](https://github.com/Jitter00/holddown/commit/bb652020ac959c285cdf89edec8fb1465c5d1e17))

## [0.48.0](https://github.com/Jitter00/holddown/compare/v0.47.1...v0.48.0) (2026-12-16)


### Features

* VLAN changes are their own findings, and one that only adds can be allowlisted ([#120](https://github.com/Jitter00/holddown/issues/120)) ([8d467a1](https://github.com/Jitter00/holddown/commit/8d467a18d1bd252205afaefffcd9a4fc4556664d))

## [0.47.1](https://github.com/Jitter00/holddown/compare/v0.47.0...v0.47.1) (2026-12-16)


### Bug fixes

* a Junos VLAN change is analysed, and management on a subinterface is a lockout ([#119](https://github.com/Jitter00/holddown/issues/119)) ([f30c5f9](https://github.com/Jitter00/holddown/commit/f30c5f9b74e5e0dc7a45bd081553552a283b4e04))

## [0.47.0](https://github.com/Jitter00/holddown/compare/v0.46.0...v0.47.0) (2026-12-15)


### Bug fixes

* a Junos block deactivated as a whole reads as going down, not as a flap ([#115](https://github.com/Jitter00/holddown/issues/115)) ([f5dd336](https://github.com/Jitter00/holddown/commit/f5dd3364a01a11217e7df34a7c3ae21847a7c0b8))

## [0.46.0](https://github.com/Jitter00/holddown/compare/v0.45.3...v0.46.0) (2026-12-15)


### Features

* a change file can hold a change to OSPF, interface errors and traffic ([#112](https://github.com/Jitter00/holddown/issues/112)) ([8642a26](https://github.com/Jitter00/holddown/commit/8642a26b12afd2c953ac557f8a3dfc9c1602ea56))

## [0.45.3](https://github.com/Jitter00/holddown/compare/v0.45.2...v0.45.3) (2026-12-15)


### Bug fixes

* a model's summary is shown under the plain impact analysis label ([#108](https://github.com/Jitter00/holddown/issues/108)) ([6438444](https://github.com/Jitter00/holddown/commit/643844470bcc50c10b186baaa4253c8684167649))

## [0.45.2](https://github.com/Jitter00/holddown/compare/v0.45.1...v0.45.2) (2026-12-15)


### Bug fixes

* a router drained in the IGP is not "the IGP is started" ([#107](https://github.com/Jitter00/holddown/issues/107)) ([6fdb454](https://github.com/Jitter00/holddown/commit/6fdb454b671518bae21b6a24a13826c58856462d))

## [0.45.1](https://github.com/Jitter00/holddown/compare/v0.45.0...v0.45.1) (2026-12-15)


### Bug fixes

* an approval request without the evidence, and Category for Findings ([#106](https://github.com/Jitter00/holddown/issues/106)) ([86fcac4](https://github.com/Jitter00/holddown/commit/86fcac447aa2bd27c510e44ab0ec4092cb703386))

## [0.45.0](https://github.com/Jitter00/holddown/compare/v0.44.1...v0.45.0) (2026-12-15)


### Features

* a verdict for a change that moves traffic and cuts nothing ([#104](https://github.com/Jitter00/holddown/issues/104)) ([6e324c0](https://github.com/Jitter00/holddown/commit/6e324c0ed1cc8e9b4de9eba1cdfe67f41dba20a9))

## [0.44.1](https://github.com/Jitter00/holddown/compare/v0.44.0...v0.44.1) (2026-12-15)


### Bug fixes

* one impact line for several routers, and the state set apart ([#100](https://github.com/Jitter00/holddown/issues/100)) ([a46cf31](https://github.com/Jitter00/holddown/commit/a46cf31dd31148a0c44e8852eef7ddbd3ab44ba4))

## [0.44.0](https://github.com/Jitter00/holddown/compare/v0.43.0...v0.44.0) (2026-12-15)


### Features

* the impact analysis in a model's words, for the approver ([#99](https://github.com/Jitter00/holddown/issues/99)) ([aeac170](https://github.com/Jitter00/holddown/commit/aeac170bcbb662b97ce6af1d8721a7a5b00ee81c))

## [0.43.0](https://github.com/Jitter00/holddown/compare/v0.42.0...v0.43.0) (2026-12-15)


### Features

* holddown show lays a request out as the Slack message does ([#98](https://github.com/Jitter00/holddown/issues/98)) ([cf5ac5c](https://github.com/Jitter00/holddown/commit/cf5ac5cbc1aaf668dc67268f279ce2023b496577))

## [0.42.0](https://github.com/Jitter00/holddown/compare/v0.41.0...v0.42.0) (2026-12-14)


### Features

* junos-mcp-server's template tool, as a dry run or a change set ([#95](https://github.com/Jitter00/holddown/issues/95)) ([9465d3c](https://github.com/Jitter00/holddown/commit/9465d3c8cc77bd453d108fc07903a8dc6edbcfee))

## [0.41.0](https://github.com/Jitter00/holddown/compare/v0.40.0...v0.41.0) (2026-12-14)


### Features

* a read-only adapter for pyATS_MCP ([#93](https://github.com/Jitter00/holddown/issues/93)) ([f633761](https://github.com/Jitter00/holddown/commit/f633761509a537521daeb0e191c05c26335637fa))

## [0.40.0](https://github.com/Jitter00/holddown/compare/v0.39.0...v0.40.0) (2026-12-14)


### Features

* dry-run a production change again before its commit ([#91](https://github.com/Jitter00/holddown/issues/91)) ([1c71377](https://github.com/Jitter00/holddown/commit/1c71377d5b0f8e04029cecc8e7bdb308e6fd185a))

## [0.39.0](https://github.com/Jitter00/holddown/compare/v0.38.1...v0.39.0) (2026-12-14)


### Features

* holddown slack --check, a Slack quick start, and the SR Linux lab with Slack ([#89](https://github.com/Jitter00/holddown/issues/89)) ([9408703](https://github.com/Jitter00/holddown/commit/94087038d343527bbac33cde0a72a4b100f8fab8))

## [0.38.1](https://github.com/Jitter00/holddown/compare/v0.38.0...v0.38.1) (2026-12-14)


### Bug fixes

* **deps:** run multivendor-netconf-mcp 0.5.1 ([#87](https://github.com/Jitter00/holddown/issues/87)) ([98207ab](https://github.com/Jitter00/holddown/commit/98207ab42ab01ed3c553a83b7dbf6264a32e9b4f))

## [0.38.0](https://github.com/Jitter00/holddown/compare/v0.37.0...v0.38.0) (2026-12-14)


### Features

* a shorter approval message, all-at-once change set commits, and safer IOS commits ([#85](https://github.com/Jitter00/holddown/issues/85)) ([ad4cdef](https://github.com/Jitter00/holddown/commit/ad4cdefe94803352a2eafc45598fffc41bfab84c))

## [0.37.0](https://github.com/Jitter00/holddown/compare/v0.36.0...v0.37.0) (2026-12-13)


### Features

* bound the impact of a used routing policy, and run the impact reads on IGP labs ([#82](https://github.com/Jitter00/holddown/issues/82)) ([9928249](https://github.com/Jitter00/holddown/commit/99282494d1f224029a8388323b3fd4cd53694d6b))

## [0.36.0](https://github.com/Jitter00/holddown/compare/v0.35.0...v0.36.0) (2026-12-13)


### Features

* read NetBox directly through its REST API ([#79](https://github.com/Jitter00/holddown/issues/79)) ([3665dc1](https://github.com/Jitter00/holddown/commit/3665dc12c68a2def742e4c253c99dd878ff67ddc))

## [0.35.0](https://github.com/Jitter00/holddown/compare/v0.34.0...v0.35.0) (2026-12-13)


### Features

* policy rules on the impact analysis, and the topology from NetBox or Nautobot ([#77](https://github.com/Jitter00/holddown/issues/77)) ([0a99bc5](https://github.com/Jitter00/holddown/commit/0a99bc51f790861489ef3a03626fa4bf34261a69))

## [0.34.0](https://github.com/Jitter00/holddown/compare/v0.33.0...v0.34.0) (2026-12-13)


### Features

* impact analysis on the routers' IGP, BGP groups, routing changes and received routes ([#75](https://github.com/Jitter00/holddown/issues/75)) ([e8cf52a](https://github.com/Jitter00/holddown/commit/e8cf52a3a9b213069fb07a664a07c0800a10dfa4))

## [0.33.0](https://github.com/Jitter00/holddown/compare/v0.32.0...v0.33.0) (2026-12-13)


### Features

* BGP neighbours in a VRF on every platform ([#73](https://github.com/Jitter00/holddown/issues/73)) ([18b68e3](https://github.com/Jitter00/holddown/commit/18b68e319d4c2e97871c0d938faf2f9bb53b35ea))

## [0.32.0](https://github.com/Jitter00/holddown/compare/v0.31.0...v0.32.0) (2026-12-13)


### Features

* impact analysis on every platform, and the routers' state at the dry run ([#71](https://github.com/Jitter00/holddown/issues/71)) ([241246e](https://github.com/Jitter00/holddown/commit/241246eae1340e98504e7de43d40c03a63bb532e))

## [0.31.0](https://github.com/Jitter00/holddown/compare/v0.30.0...v0.31.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* a policy without a `topology:` section no longer loads. Add `topology: {file: topology.yaml}` and list the routers and links there.

### Features

* every policy names a topology file ([#69](https://github.com/Jitter00/holddown/issues/69)) ([d6e4ceb](https://github.com/Jitter00/holddown/commit/d6e4cebd1996c58409fcd25b4a9fc756550825dd))

## [0.30.0](https://github.com/Jitter00/holddown/compare/v0.29.1...v0.30.0) (2026-12-13)


### Features

* impact analysis of a change on the network topology ([#66](https://github.com/Jitter00/holddown/issues/66)) ([1c172a8](https://github.com/Jitter00/holddown/commit/1c172a844f8a5057afc6c163b965f0b126a772c0))

## [0.29.1](https://github.com/Jitter00/holddown/compare/v0.29.0...v0.29.1) (2026-12-12)


### Bug fixes

* show the request id once in a Slack approval message ([#64](https://github.com/Jitter00/holddown/issues/64)) ([542afc8](https://github.com/Jitter00/holddown/commit/542afc8638927ddc7e49685eaf9251353a04acbe))

## [0.29.0](https://github.com/Jitter00/holddown/compare/v0.28.0...v0.29.0) (2026-12-12)


### Features

* clearer approval requests, bold labels in Slack ([#62](https://github.com/Jitter00/holddown/issues/62)) ([542dfa9](https://github.com/Jitter00/holddown/commit/542dfa9eafec96b8830aa55dc2767ab6819aac00))

## [0.28.0](https://github.com/Jitter00/holddown/compare/v0.27.0...v0.28.0) (2026-12-12)


### Features

* finer findings, as family.kind, with SNMP split by access ([#60](https://github.com/Jitter00/holddown/issues/60)) ([2e3ff4a](https://github.com/Jitter00/holddown/commit/2e3ff4ab29e38754ba0a807620a0084f308fec56))

## [0.27.0](https://github.com/Jitter00/holddown/compare/v0.26.0...v0.27.0) (2026-12-12)


### Features

* a witness that reads the router itself after a commit ([#58](https://github.com/Jitter00/holddown/issues/58)) ([5cbb9c7](https://github.com/Jitter00/holddown/commit/5cbb9c7cf3cd461f5062e708d7b9045f8cd9949b))

## [0.26.0](https://github.com/Jitter00/holddown/compare/v0.25.0...v0.26.0) (2026-12-12)


### Features

* redact secrets in what a router shows the agent ([#56](https://github.com/Jitter00/holddown/issues/56)) ([57a95cf](https://github.com/Jitter00/holddown/commit/57a95cf2d48fea556539d4d70e3b26cd37cf5aa6))

## [0.25.0](https://github.com/Jitter00/holddown/compare/v0.24.0...v0.25.0) (2026-12-11)


### Features

* approvals in Slack, and a tool that tells the agent of the answer ([#54](https://github.com/Jitter00/holddown/issues/54)) ([811e2ce](https://github.com/Jitter00/holddown/commit/811e2ce4e975ba38fcc84ce9d7f6c3412232bffe))

## [0.24.0](https://github.com/Jitter00/holddown/compare/v0.23.0...v0.24.0) (2026-12-11)


### Features

* ping and prefix checks, and change sets of more than one platform ([#52](https://github.com/Jitter00/holddown/issues/52)) ([f9e1368](https://github.com/Jitter00/holddown/commit/f9e1368d085d8414fdc97e85da236bcac545cf79))

## [0.23.0](https://github.com/Jitter00/holddown/compare/v0.22.0...v0.23.0) (2026-12-11)


### Features

* a baseline a change is held to, and what it may take down ([#50](https://github.com/Jitter00/holddown/issues/50)) ([880e5be](https://github.com/Jitter00/holddown/commit/880e5beb0a3d88de9f24e30bca28f5d86d30eae0))

## [0.22.0](https://github.com/Jitter00/holddown/compare/v0.21.0...v0.22.0) (2026-12-10)


### Features

* a reason for a change, with evidence Holddown reads itself ([#47](https://github.com/Jitter00/holddown/issues/47)) ([d36dfcb](https://github.com/Jitter00/holddown/commit/d36dfcb069ff2f24a64b9c17c41db49379472fb6))

## [0.21.0](https://github.com/Jitter00/holddown/compare/v0.20.1...v0.21.0) (2026-12-10)


### Features

* change sets, checks a change is held to, and a rollback before the timer ([#45](https://github.com/Jitter00/holddown/issues/45)) ([cf4d660](https://github.com/Jitter00/holddown/commit/cf4d6608f83c39d472b36757c82f1887bca60179))

## [0.20.1](https://github.com/Jitter00/holddown/compare/v0.20.0...v0.20.1) (2026-12-07)


### Bug fixes

* **deps:** run multivendor-netconf-mcp 0.4.3 ([#43](https://github.com/Jitter00/holddown/issues/43)) ([bad0322](https://github.com/Jitter00/holddown/commit/bad03225f555a3dfe6d8279e17df5d97b0dbc77f))

## [0.20.0](https://github.com/Jitter00/holddown/compare/v0.19.0...v0.20.0) (2026-12-06)


### Features

* a platform per router, so one proxy guards routers of more than one kind ([#41](https://github.com/Jitter00/holddown/issues/41)) ([ef89a3d](https://github.com/Jitter00/holddown/commit/ef89a3ddd7a51402a6e18a62df45c95c53f23e25))

## [0.19.0](https://github.com/Jitter00/holddown/compare/v0.18.0...v0.19.0) (2026-12-06)


### Features

* an adapter for Arista EOS ([#39](https://github.com/Jitter00/holddown/issues/39)) ([7f158d9](https://github.com/Jitter00/holddown/commit/7f158d9ce7d3b5a767544f89ecf4d01452c91c16))

## [0.18.0](https://github.com/Jitter00/holddown/compare/v0.17.0...v0.18.0) (2026-12-05)


### Features

* the SR Linux and IOS servers come with Holddown ([#35](https://github.com/Jitter00/holddown/issues/35)) ([6cffa29](https://github.com/Jitter00/holddown/commit/6cffa296c003639b8f531abe764af75fa46215ef))


### Bug fixes

* the defaults and the README are for an installed Holddown, not for a checkout ([#36](https://github.com/Jitter00/holddown/issues/36)) ([41f6551](https://github.com/Jitter00/holddown/commit/41f655162b49c4051703644d71a734f36ea169fe))

## [0.17.0](https://github.com/Jitter00/holddown/compare/v0.16.0...v0.17.0) (2026-12-04)


### Features

* the NETCONF adapters take execute_command_batch ([#31](https://github.com/Jitter00/holddown/issues/31)) ([3482185](https://github.com/Jitter00/holddown/commit/348218507f461e5f74a3d5bea65b663b72afafdb))

## [0.16.0](https://github.com/Jitter00/holddown/compare/v0.15.0...v0.16.0) (2026-12-04)


### Features

* the NETCONF adapters run multivendor-netconf-mcp with host key checking ([#29](https://github.com/Jitter00/holddown/issues/29)) ([dd95d7c](https://github.com/Jitter00/holddown/commit/dd95d7cf9677f51566642ecbca93832323d224f1))

## [0.15.0](https://github.com/Jitter00/holddown/compare/v0.14.0...v0.15.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* lab/netconf_mcp.py is gone. A policy that runs it has to run multivendor-netconf-mcp, and the routers' model tables have to be read again with its --models, into its own state folder.

### Features

* the NETCONF adapters run multivendor-netconf-mcp ([#27](https://github.com/Jitter00/holddown/issues/27)) ([2fde451](https://github.com/Jitter00/holddown/commit/2fde451bb93d4ab8f003984e6356aed4e4d03ad4))

## [0.14.0](https://github.com/Jitter00/holddown/compare/v0.13.0...v0.14.0) (2026-12-03)


### Features

* the agent is told the command rules with the command tool ([#25](https://github.com/Jitter00/holddown/issues/25)) ([6840be0](https://github.com/Jitter00/holddown/commit/6840be0cf86b927fba0024eada3b1ed804b964ab))

## [0.13.0](https://github.com/Jitter00/holddown/compare/v0.12.0...v0.13.0) (2026-12-03)


### Features

* junos_netconf adapter, for Junos through the lab's NETCONF server ([#23](https://github.com/Jitter00/holddown/issues/23)) ([a479db7](https://github.com/Jitter00/holddown/commit/a479db730a81df1f29beadb0fc5a763002dca1f9))

## [0.12.0](https://github.com/Jitter00/holddown/compare/v0.11.4...v0.12.0) (2026-12-03)


### Features

* Junos in the lab's NETCONF server ([#21](https://github.com/Jitter00/holddown/issues/21)) ([47d5013](https://github.com/Jitter00/holddown/commit/47d5013fb02614f5c14f3666a12ea249238a1fc5))

## [0.11.4](https://github.com/Jitter00/holddown/compare/v0.11.3...v0.11.4) (2026-12-03)


### Bug fixes

* classify IOS XE and IOS XR changes by their path, with list keys from the router's YANG modules ([#19](https://github.com/Jitter00/holddown/issues/19)) ([87b554a](https://github.com/Jitter00/holddown/commit/87b554ab56e5a6d62290ccad303f9b3a4ee8f8d3))

## [0.11.3](https://github.com/Jitter00/holddown/compare/v0.11.2...v0.11.3) (2026-12-03)


### Bug fixes

* Junos groups with a quoted name or a wildcard interface are lockout ([#17](https://github.com/Jitter00/holddown/issues/17)) ([aa19c7d](https://github.com/Jitter00/holddown/commit/aa19c7d13b36e970433cddb6f515108b9b5dd4c2))

## [0.11.2](https://github.com/Jitter00/holddown/compare/v0.11.1...v0.11.2) (2026-12-03)


### Bug fixes

* bastion findings from an install on a fresh host ([#15](https://github.com/Jitter00/holddown/issues/15)) ([55b4558](https://github.com/Jitter00/holddown/commit/55b4558658b53a709c4a04647d1dadf151c56b9e))

## [0.11.1](https://github.com/Jitter00/holddown/compare/v0.11.0...v0.11.1) (2026-12-01)


### Bug fixes

* try again when a router cannot be asked whether it rolled back ([d6cbd90](https://github.com/Jitter00/holddown/commit/d6cbd907b0f3f6c6ff795d90217e01aa7d03d3ed))

## [0.11.0](https://github.com/Jitter00/holddown/compare/v0.10.1...v0.11.0) (2026-12-01)


### Features

* holddown sweep, to look at routers after a timer with no agent connected ([f88c6e5](https://github.com/Jitter00/holddown/commit/f88c6e58c340c34952050fbd4555e2ad43f7e89e))

## [0.10.1](https://github.com/Jitter00/holddown/compare/v0.10.0...v0.10.1) (2026-12-01)


### Bug fixes

* take commits on one router one at a time, across proxies ([0ea79a9](https://github.com/Jitter00/holddown/commit/0ea79a9390fb46804bd31b6a48d9999b1aa092c1))

## [0.10.0](https://github.com/Jitter00/holddown/compare/v0.9.0...v0.10.0) (2026-12-01)


### Features

* keep dry-run plans and approval requests across a reconnect ([9e31c0d](https://github.com/Jitter00/holddown/commit/9e31c0de5865c2786e63a2000daa3158ae2e3de0))

## [0.9.0](https://github.com/Jitter00/holddown/compare/v0.8.0...v0.9.0) (2026-12-01)


### Features

* keep unconfirmed commits on disk, across connections and engineers ([7b3cfc1](https://github.com/Jitter00/holddown/commit/7b3cfc18025c112748d977e6089d90feab03d71e))
* tell a person when a rule was set aside or a router did something else ([0df8dae](https://github.com/Jitter00/holddown/commit/0df8daef9d61b544f2d8851fbc8440ee47731cc4))

## [0.8.0](https://github.com/Jitter00/holddown/compare/v0.7.0...v0.8.0) (2026-12-01)


### Features

* hold a confirm until the BGP sessions are what the change means ([aa4549e](https://github.com/Jitter00/holddown/commit/aa4549e311ea6100143a72b89d1c6aa31eff09cb))

## [0.7.0](https://github.com/Jitter00/holddown/compare/v0.6.0...v0.7.0) (2026-12-01)


### Features

* check the router when a timer runs out, and cap the timer ([e496c6e](https://github.com/Jitter00/holddown/commit/e496c6e891abea6fb3d537916c3cd65736994e7a))

## [0.6.0](https://github.com/Jitter00/holddown/compare/v0.5.0...v0.6.0) (2026-12-01)


### Features

* refuse to confirm a commit that differs from its dry run ([cd1ae85](https://github.com/Jitter00/holddown/commit/cd1ae852ea122885b89f38c1e8b310d87dceb7c0))
* treat more changes as a lockout ([19298d6](https://github.com/Jitter00/holddown/commit/19298d64f59f17dc9e73cb599678f3763fe1084f))


### Bug fixes

* refuse show commands that run a second command or write a file ([01ab58e](https://github.com/Jitter00/holddown/commit/01ab58e06d9e35afb98317228b1f8c1ef522bdbc))

## [0.5.0](https://github.com/Jitter00/holddown/compare/v0.4.0...v0.5.0) (2026-12-01)


### Features

* requester identity, a four-eyes rule with break-glass, and a commit tag ([99cc53c](https://github.com/Jitter00/holddown/commit/99cc53c00c35db34136f962d88d753141778e39a))


### Bug fixes

* refuse Junos show commands whose pipe writes a file ([bd7af9f](https://github.com/Jitter00/holddown/commit/bd7af9f5ff31edddb0cba649b96c39e1c1bffe94))
* undo an unconfirmed change on IOS XE when the router does not ([1c578d7](https://github.com/Jitter00/holddown/commit/1c578d7b816801eb4311c5b2975de412f63ea003))

## [0.4.0](https://github.com/Jitter00/holddown/compare/v0.3.0...v0.4.0) (2026-12-01)


### Features

* say at the dry run what the commit will meet ([2fa4271](https://github.com/Jitter00/holddown/commit/2fa427174ace375a7ca51c271beaf43e852c413f))


### Bug fixes

* keep known management interfaces while the inventory is unreadable ([dec0dc9](https://github.com/Jitter00/holddown/commit/dec0dc97a46e493c6e21f95a5f20f879c0fb376e))

## [0.3.0](https://github.com/Jitter00/holddown/compare/v0.2.0...v0.3.0) (2026-11-30)


### Features

* add Cisco IOS support with a CML lab ([9692c63](https://github.com/Jitter00/holddown/commit/9692c6323884ed288df2d6d0fb79f0d7b3ccb78e))
* add Cisco IOS XE support over NETCONF with a CML lab ([764210c](https://github.com/Jitter00/holddown/commit/764210ce9111baae70f079047883c60ba77e2c43))
* add Cisco IOS XR support over NETCONF ([d59698a](https://github.com/Jitter00/holddown/commit/d59698a7739b76af64a66cc6e6b4881673e45727))
* add scripts to set up an agent machine and to admit its keys ([6e62ec6](https://github.com/Jitter00/holddown/commit/6e62ec62fbb9158c9c11d30db965e9311356461c))
* let one bastion run a proxy per upstream server ([0072991](https://github.com/Jitter00/holddown/commit/0072991fdab96191d250116cebb79976ccd5c5f4))
* read device facts from Nautobot as well ([67d9d0e](https://github.com/Jitter00/holddown/commit/67d9d0ef86f83a3eb8c8f59a891d4b8a7d5d7b81))
* read device facts from NetBox through its MCP server ([c7548ce](https://github.com/Jitter00/holddown/commit/c7548cee287f0f060c67c87ee33fcf3ecf07d607))
* use the common list of approvers when a policy has none of its own ([c480463](https://github.com/Jitter00/holddown/commit/c4804637242e0ef7e1f5575816d14419b2c4e7c6))


### Bug fixes

* name every bastion proxy the same way for agent machines ([f4aa505](https://github.com/Jitter00/holddown/commit/f4aa505553d85e8f6351f61c999640024e18b531))

## [0.2.0](https://github.com/Jitter00/holddown/compare/v0.1.0...v0.2.0) (2026-11-30)


### Features

* add Nokia SR Linux support with a containerlab lab ([54892c6](https://github.com/Jitter00/holddown/commit/54892c6a7f531bac72e45d7234467df723e1effc))

## [0.1.0](https://github.com/Jitter00/holddown/compare/v0.0.1...v0.1.0) (2026-11-30)


### Features

* initial public release ([3d1f78b](https://github.com/Jitter00/holddown/commit/3d1f78b0cc7e75433513f6eee0d4e3cedaa206fc))
