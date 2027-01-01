"""Several MCP servers behind one proxy, as if they were one.

The rules and the proxy speak to one server: they list its tools and call them. A policy with
`upstreams` names more than one, and this module stands in between with the same two methods
as an MCP session. It sends each call to the server of the router it names, and what differs
between the servers is translated here and nowhere else:

- the tools most of them have in common go by one name (`adapters.COMMON`), whatever the
  router's server calls them;
- the rollback timer is always `confirm_timeout_mins`: a minute converts to any unit exactly,
  a second does not;
- a command for several routers goes to all their servers at the same time.

A tool that one server alone has keeps its name and works for that server's routers. A server
that cannot be started, or that stops, takes its own routers out and no others.
"""
import asyncio
import contextlib

import anyio
from mcp import ClientSession, McpError, types
from mcp.client.stdio import stdio_client

from . import adapters
from . import state as st

LIST, CONFIG, COMMAND, BATCH, COMMIT = adapters.COMMON
# Seconds a server is given to start. `uvx` may have to download it first.
START_SECONDS = 180
# Names of routers in the description of a tool, which every agent session reads.
NAMED = 12


def _text(result):
    return "\n".join(block.text for block in result.content
                     if isinstance(block, types.TextContent))


def _reply(text, failed=False):
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)],
                                isError=failed)


def without_diff_args(server, tool):
    """(a server's tool as an agent is shown it, whether it declares the server's
    diff_args). The proxy gives those arguments itself: an agent that could give them
    would choose the form of the change list the rules read."""
    schema = tool.inputSchema or {}
    properties = schema.get("properties") or {}
    if not server.diff_args or not all(key in properties for key in server.diff_args):
        return tool, False
    kept = {key: value for key, value in properties.items() if key not in server.diff_args}
    return tool.model_copy(update={"inputSchema": {**schema, "properties": kept}}), True


def diff_read(server, result):
    """A reply to a commit tool that was given the server's diff_args, as the adapter
    reads one."""
    if result.isError or not server.diff_reply:
        return result
    return types.CallToolResult(
        content=[block.model_copy(update={"text": server.diff_reply(block.text)})
                 if isinstance(block, types.TextContent) else block
                 for block in result.content], isError=result.isError)


async def diff_filled(adapter, server, result, args, memory, call):
    """A reply of the commit tool in the adapter's form, with what each statement holds
    that its change list names as a whole (Platform.diff_fill). `call` calls a tool of
    the server; `memory` is {router: {line: lines}}, what the dry runs of this session
    read."""
    if result.isError or not (adapter and adapter.diff_fill):
        return result
    tool, more, whole, held, filled = adapter.diff_fill()
    text = _text(result)
    lines = whole(text)
    if not lines:
        return result
    router = args.get(server.router, "")
    known = memory.setdefault(router, {})
    if args.get(server.dry_run):
        try:
            reply = await call(tool, {server.router: router, **more})
            found = held(lines, None if reply.isError else _text(reply))
        except Exception:               # noqa: BLE001  the server is gone or answers badly
            found = {}
        for line in lines:
            known.pop(line, None)
        known.update(found)
        st.audit("diff-held", router=router, lines=len(lines), read=len(found))
    found = {line: known[line] for line in lines if line in known}
    # A server that declares what its replies hold gives the text a second time.
    structured = result.structuredContent
    if isinstance(structured, dict) and isinstance(structured.get("result"), str):
        structured = {**structured, "result": filled(structured["result"], found)}
    return result.model_copy(update={
        "structuredContent": structured,
        "content": [block.model_copy(update={"text": filled(block.text, found)})
                    if isinstance(block, types.TextContent) else block
                    for block in result.content]})


class Single:
    """One server behind the proxy, with the two methods of its MCP session. Its commit
    tool is asked for the change list in the form the adapter reads (Server.diff_args),
    where it declares those arguments, and its replies are then turned into that form."""

    def __init__(self, session, policy):
        self.session, self.policy = session, policy
        self.server, self.commit = policy.server, policy.commit
        self.asks = None            # whether the commit tool declares the arguments
        self.held = {}              # router -> what its dry runs read (diff_filled)

    async def list_tools(self):
        listed = await self.session.list_tools()
        tools, self.asks = [], False
        for tool in listed.tools:
            if tool.name == self.commit:
                tool, self.asks = without_diff_args(self.server, tool)
            tools.append(tool)
        return types.ListToolsResult(tools=tools)

    async def call_tool(self, name, args=None):
        if name != self.commit:
            return await self.session.call_tool(name, args)
        if self.asks is None and self.server.diff_args:
            await self.list_tools()
        if self.asks:
            result = diff_read(self.server, await self.session.call_tool(
                name, {**(args or {}), **self.server.diff_args}))
        else:
            result = await self.session.call_tool(name, args)
        adapter = self.policy.adapter_for((args or {}).get(self.server.router))
        return await diff_filled(adapter, self.server, result, args or {}, self.held,
                                 self.session.call_tool)


def single(session, policy):
    """The policy's one server as the proxy asks it; a session that is wrapped already,
    or several servers as one, as it is."""
    if isinstance(session, (Single, Upstreams)) or not (
            policy.server.diff_args or any(a.diff_fill for a in policy.adapters().values())):
        return session
    return Single(session, policy)


# What a call to a server that has stopped ends in.
GONE = (anyio.ClosedResourceError, anyio.BrokenResourceError, anyio.EndOfStream)


class Unavailable(RuntimeError):
    """The server of a router did not start, or stopped."""


class Upstreams:
    """`sessions` is {server name: its MCP session}, `down` {server name: why it is not
    there}."""

    def __init__(self, policy, sessions, down=None):
        self.policy, self.sessions, self.down = policy, dict(sessions), dict(down or {})
        self.servers = {name: adapters.server(name) for name in policy.upstreams}
        self.offers = {}        # server name -> {its own tool name: the tool}
        self.asks = set()       # the servers whose commit tool declares their diff_args
        self.held = {}          # router -> what its dry runs read (diff_filled)

    def server_of(self, router):
        """The server a router is behind; None for one the policy does not list."""
        adapter = self.policy.adapter_for(router)
        return self.servers[adapter.server.name] if adapter else None

    def routers(self, server):
        return sorted(router for router, adapter in self.policy.platforms.items()
                      if adapter.server.name == server.name)

    # -- the tools ---------------------------------------------------------------------

    async def _look(self):
        """What each server offers. One that does not answer is down from here on."""
        async def one(name):
            try:
                listed = await self.sessions[name].list_tools()
                return name, {tool.name: tool for tool in listed.tools}
            except Exception as error:      # noqa: BLE001  it stopped, or answers badly
                self.lose(name, f"{type(error).__name__}: {error}")
                return name, None
        found = await asyncio.gather(*(one(name) for name in list(self.sessions)
                                       if name not in self.down))
        for name, tools in found:
            if tools is None:
                continue
            server = self.servers[name]
            commit = self.own_name(server, COMMIT)
            self.asks.discard(name)
            if commit in tools:
                tools[commit], asks = without_diff_args(server, tools[commit])
                if asks:
                    self.asks.add(name)
            self.offers[name] = tools

    def lose(self, name, why):
        if name not in self.down:
            self.down[name] = why
            st.audit("upstream-unavailable", upstream=name, note=why[:300],
                     routers=self.routers(self.servers[name]))

    def own_name(self, server, tool):
        """What a server calls one of the common tools; any other tool by its own name."""
        return server.common.get(tool, tool)

    def tool(self, server, name):
        """A server's tool behind the name an agent uses, or None when it has none."""
        if name in server.common.values() and name not in server.common:
            return None         # its own name for a common tool: one name is enough
        return self.offers.get(server.name, {}).get(self.own_name(server, name))

    def _who(self, servers):
        """The routers of these servers, for a description."""
        names = sorted(router for server in servers for router in self.routers(server))
        more = len(names) - NAMED
        return ", ".join(names[:NAMED]) + (f" and {more} more" if more > 0 else "")

    async def list_tools(self):
        await self._look()
        names = [LIST, CONFIG, COMMAND, BATCH]
        for server in self.servers.values():
            theirs = [name for name in self.offers.get(server.name, {})
                      if name not in server.common.values()]
            names += [name for name in theirs if name not in names]
        return types.ListToolsResult(tools=[
            tool for tool in map(self._merged, names) if tool is not None])

    def _merged(self, name):
        """One tool for the agent out of what the servers have under this name."""
        if name == LIST:
            return types.Tool(
                name=LIST, inputSchema={"type": "object", "properties": {}},
                description="List the routers Holddown guards, with the platform of each. "
                            "The platform says how a command and a change are written.")
        has = {server.name: tool for server in self.servers.values()
               if (tool := self.tool(server, COMMAND if name == BATCH else name))}
        if not has:
            return None
        behind = [self.servers[one] for one in has]
        several = len(self.servers) > 1
        properties, needed = {}, None
        for server in behind:
            schema = has[server.name].inputSchema or {}
            for key, said in (schema.get("properties") or {}).items():
                key, said = self._argument(server, key, said)
                properties.setdefault(key, (said, []))[1].append(server)
            asked = set(schema.get("required") or ())
            needed = asked if needed is None else needed & asked
        shown = {}
        for key, (said, takers) in properties.items():
            if several and len(takers) < len(self.servers):
                note = f"Only for {self._who(takers)}."
                said = {**said, "description": " ".join(
                    filter(None, [said.get("description"), note]))}
            shown[key] = said
        if name == BATCH:
            shown = {"router_names": {"type": "array", "items": {"type": "string"}},
                     **{key: said for key, said in shown.items() if key != "router_name"}}
            needed = {"router_names", "command"}
            text = ("Run one command on several routers at the same time and return each "
                    "router's output under a line `=== name ===`. A router that fails gives "
                    "its error under its name and does not stop the others. Every argument "
                    f"but `router_names` is as for {COMMAND}. The same command is rarely "
                    "right on two platforms.")
        else:
            text = self._described(name, behind, has)
        return types.Tool(name=name, description=text, inputSchema={
            "type": "object", "properties": shown, "required": sorted(needed or ())})

    @staticmethod
    def _argument(server, key, said):
        """An argument of a server's tool as the agent sees it: the timer is the one that
        has another name and unit on some."""
        if key != server.timer:
            return key, said
        return adapters.TIMER, {
            "type": "integer", "description": "The rollback timer, in whole minutes: a "
            "router undoes the change after it unless the change is confirmed."}

    def _described(self, name, behind, has):
        """Each server's own words for its tool, with the routers they are for."""
        own = {server.name: (has[server.name].description or "").strip() for server in behind}
        if len(self.servers) == 1:
            text = own[behind[0].name]
        else:
            text = "\n\n".join(
                f"For {self._who([server])} ({server.name}):\n{own[server.name]}"
                for server in behind if self.routers(server))
            if name == COMMIT:
                text = ("Change a router's configuration. How `config_text` is written "
                        f"depends on the router; {LIST} says which platform it is.\n\n{text}")
        other = sorted({server.timer for server in behind} - {adapters.TIMER})
        if name == COMMIT and other:
            text += (f"\n\nThrough Holddown the rollback timer is `{adapters.TIMER}`, in whole "
                     f"minutes, for every router: give it where the text above says "
                     f"`{other[0]}`.")
        return text

    def offered(self, tool, router):
        """Whether the server of this router has the tool."""
        server = self.server_of(router)
        return bool(server and server.name not in self.down and self.tool(server, tool))

    # -- the calls ---------------------------------------------------------------------

    def problem(self, name, args):
        """(rule, reason) when a call cannot reach the routers it names as it is written,
        found before anything is sent. None when it can."""
        if name == LIST:
            return None
        listed = args.get("router_names") if name == BATCH else [args.get("router_name")]
        if not isinstance(listed, list) or not listed or not all(
                isinstance(router, str) and router for router in listed):
            return ("bad-argument", f"{name} takes " + (
                "`router_names`, a list of router names." if name == BATCH
                else "`router_name`, the name of one router."))
        for router in listed:
            server = self.server_of(router)
            if server is None:
                return ("unknown-platform",
                        f"Holddown's policy does not list {router}, so there is no telling "
                        f"which server it is behind. {LIST} shows the routers there are.")
            if server.name in self.down:
                return ("upstream-unavailable",
                        f"{router} is behind {server.name}, which is not running "
                        f"({self.down[server.name][:200]}). Nothing was sent. The routers of "
                        f"the other servers work. Tell the human, who has to start this "
                        f"session again once it is repaired.")
            tool = self.tool(server, COMMAND if name == BATCH else name)
            if tool is None:
                theirs = sorted(one for one in self._names(server)
                                if one in self.policy.read | self.policy.command)
                return ("not-on-this-router",
                        f"{name} is not there for {router}, which is behind {server.name}. "
                        f"What can be read there: {', '.join(theirs)}.")
            known = {self._argument(server, key, None)[0]
                     for key in (tool.inputSchema or {}).get("properties") or {}}
            if name in self.policy.command and self.policy.redact.on:
                known |= set(self.policy.server.filters)        # the proxy applies these
            extra = sorted(set(args) - known - {"router_names"})
            if extra:
                return ("not-on-this-router",
                        f"{name} does not take {', '.join(extra)} for {router}, which is "
                        f"behind {server.name}. It takes {', '.join(sorted(known))} there.")
        return None

    def _names(self, server):
        back = {theirs: common for common, theirs in server.common.items()}
        return {back.get(name, name) for name in self.offers.get(server.name, {})}

    async def call_tool(self, name, args=None):
        args = args or {}
        if name == LIST:
            return await self._list()
        if name == BATCH:
            return await self._batch(args)
        server = self.server_of(args.get("router_name"))
        if server is None:
            raise Unavailable(f"no server is known for {args.get('router_name')!r}")
        return await self._send(server, name, args)

    async def _send(self, server, name, args):
        if server.name in self.down:
            raise Unavailable(f"{server.name} is not running ({self.down[server.name]})")
        if adapters.TIMER in args and server.timer != adapters.TIMER:
            args = dict(args)
            args[server.timer] = args.pop(adapters.TIMER) * 60 // server.timer_seconds
        asks = False
        if name == COMMIT and server.diff_args:
            if server.name not in self.offers:      # a sweep calls without listing first
                await self._look()
            asks = server.name in self.asks
            if asks:
                args = {**args, **server.diff_args}
        try:
            result = await self.sessions[server.name].call_tool(self.own_name(server, name),
                                                                args)
        except (*GONE, McpError) as error:
            if isinstance(error, McpError) and error.error.code != types.CONNECTION_CLOSED:
                raise
            self.lose(server.name, "it stopped during the session")
            raise Unavailable(f"{server.name} stopped while it was asked. Its routers are out "
                              f"until this session is started again: tell the human.") from error
        # A schema of the server's own for its replies is not passed on (see _merged), so
        # neither is what goes with it.
        result = types.CallToolResult(content=list(result.content), isError=result.isError)
        if asks:
            result = diff_read(server, result)
        if name != COMMIT:
            return result
        adapter = getattr(self.policy, "adapter_for", lambda router: None)(
            args.get(server.router))
        return await diff_filled(adapter, server, result, args, self.held,
                                 self.sessions[server.name].call_tool)

    async def _list(self):
        """The policy's routers, each with its platform, and what is wrong with one that
        its server does not have."""
        async def one(server):
            if server.name in self.down:
                return server.name, f"{server.name} is not running"
            try:
                reply = await self._send(server, LIST, {})
                if reply.isError:
                    return server.name, f"{server.name} did not answer"
                return server.name, _text(reply)
            except Exception:       # noqa: BLE001  it stopped, or answers badly
                return server.name, f"{server.name} did not answer"
        said = dict(await asyncio.gather(*(one(server) for server in self.servers.values())))
        lines = []
        for router, adapter in sorted(self.policy.platforms.items()):
            server, note = adapter.server.name, ""
            if said[server].startswith(f"{server} "):
                note = f": cannot be reached, {said[server]}"
            elif not _names(said[server], router):
                note = f": not in the device list of {server}"
            lines.append(f"{router} ({adapter.platform.name}){note}")
        return _reply("\n".join(lines) or "The policy lists no routers.")

    async def _batch(self, args):
        """One command on routers of any server, all asked at the same time."""
        names = list(dict.fromkeys(args["router_names"]))
        rest = {key: value for key, value in args.items() if key != "router_names"}
        by_server = {}
        for router in names:
            server = self.server_of(router)
            by_server.setdefault(server.name if server else "", []).append(router)

        def section(server, router, text, failed=False):
            """A failure says so in the one way that is read for every server: it is no look
            at the router, which a confirm waits for."""
            text = text.strip()
            if text.startswith("Error") or not (
                    failed or text.startswith(server.failure_prefixes)):
                return text
            return f"Error on {router}: {text}"

        async def alone(server, router):
            try:
                reply = await self._send(server, COMMAND, {"router_name": router, **rest})
                return {router: section(server, router, _text(reply), reply.isError)}
            except Exception as error:      # noqa: BLE001  one router's failure is its own
                return {router: f"Error on {router}: {error}"}

        async def together(server, routers):
            """With the server's own tool for it where it has one, else one by one."""
            found = {}
            if len(routers) > 1 and server.batch_results and self.tool(server, BATCH):
                try:
                    reply = await self._send(server, BATCH, {"router_names": routers, **rest})
                    found = {} if reply.isError else {
                        router: section(server, router, text)
                        for router, text in server.batch_results(_text(reply)).items()
                        if router in routers and text is not None}
                except Exception:           # noqa: BLE001  asked one by one below
                    found = {}
            left = [router for router in routers if router not in found]
            for one in await asyncio.gather(*(alone(server, router) for router in left)):
                found.update(one)
            return found

        answers = {}
        for found in await asyncio.gather(*(
                together(self.servers[name], routers) for name, routers in by_server.items()
                if name)):
            answers.update(found)
        return _reply("\n\n".join(
            f"=== {router} ===\n"
            f"{answers.get(router, f'Error on {router}: no server is known for it').strip()}"
            for router in names))


def _names(text, router):
    """Whether a server's list of routers has this one, as a word of its own."""
    return router in text.replace('"', " ").replace(",", " ").replace("'", " ").split()


async def start(policy, stack, errlog, command_of, only=None):
    """Start the policy's servers, or those named in `only`. One that cannot be started
    does not stop the others."""
    sessions, down = {}, {}
    for name, settings in policy.upstreams.items():
        if only is not None and name not in only:
            continue
        try:
            async with contextlib.AsyncExitStack() as own:
                streams = await own.enter_async_context(
                    stdio_client(command_of(settings), errlog=errlog))
                sessions[name] = await own.enter_async_context(ClientSession(*streams))
                stack.push_async_exit(own.pop_all())
        except Exception as error:      # noqa: BLE001  no such program, say
            sessions.pop(name, None)
            down[name] = f"it could not be started: {type(error).__name__}: {error}"

    async def ready(name):
        try:
            await asyncio.wait_for(sessions[name].initialize(), START_SECONDS)
        except Exception as error:      # noqa: BLE001  it stopped at once, or never answers
            down[name] = f"it did not start: {type(error).__name__}: {error}"
    await asyncio.gather(*(ready(name) for name in sessions))
    made = Upstreams(policy, sessions)
    for name in policy.upstreams:
        if name in down:
            made.lose(name, down[name])
        elif name not in sessions:
            made.down[name] = "it was not needed"
    return made
