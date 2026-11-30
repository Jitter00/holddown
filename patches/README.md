# Patches for upstream MCP servers

The patches in this folder modify other projects' code and are offered under those projects'
licences, not under Holddown's MIT licence. junos-mcp-server is Apache-2.0.

## junos-mcp-server-legacy-pending-detection.patch

For [junos-mcp-server](https://github.com/Juniper/junos-mcp-server) at commit `2fb721a`.

The server decides whether a `commit confirmed` is pending by looking for
`<commit-confirmed>rollback pending</commit-confirmed>` on the newest commit-history entry.
Junos 20.4R3.8 does not emit that element: during a pending commit, `show system commit |
display xml` shows only `<comment>commit confirmed, rollback in N mins</comment>` (checked on
vSRX 20.4R3.8, 2026-11-30). Without the patch, `confirm_commit` always answers that nothing
is pending, and the router rolls every change back.

The patch adds an opt-in fallback that reads the comment instead. Enable it by setting
`JUNOS_LEGACY_PENDING_DETECTION: "1"` under `upstream: env:` in `policy.yaml`. Leave it off on
newer Junos, where the comment stays after confirmation.

Apply with:

    git -C junos-mcp-server checkout 2fb721a
    git -C junos-mcp-server apply /path/to/holddown/patches/junos-mcp-server-legacy-pending-detection.patch
