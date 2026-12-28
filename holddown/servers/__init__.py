"""Three small MCP servers that come with Holddown, for platforms with no published server
that offers a dry run with the device's own diff and a commit the device undoes by itself:
Nokia SR Linux (`holddown-srlinux-mcp`), Cisco IOS over SSH (`holddown-ios-mcp`) and Cisco
NX-OS over SSH (`holddown-nxos-mcp`).

They are upstreams like any other: Holddown starts one as its own process and guards it
through the adapter of the same name. None applies any rules. Connected to an agent
directly, it commits whatever it is given.
"""
