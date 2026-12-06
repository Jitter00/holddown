"""Holddown MCP proxy: sits between an agent and one upstream MCP server.

    agent --stdio--> holddown.proxy --stdio--> upstream (for example junos-mcp-server)

Every tools/call is decided by holddown.policy.decide() before it is forwarded.
"""
import asyncio
import contextlib
import os
import re
import secrets
import time
from pathlib import Path

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from . import policy as pol
from . import signing
from . import state as st


class Refused(Exception):
    """Raised to hand the agent a refusal; the SDK turns it into an isError result."""


def _text(result):
    return "\n".join(c.text for c in result.content if getattr(c, "text", None))


def _approval_gate(verdict, plan, session, policy, timer=0):
    """Turn an `ask` verdict into allow (signed approval, used once) or a refusal.

    The request's nonce, router and diff come from this proxy's memory, never from the
    approval file, so a signature only counts for the request this session issued. Every
    request has its own id and its own file: asking again for the same change, from this
    session or another, gets a new id, so an old approval is never mistaken for a new one.
    """
    digest, change = verdict.change_hash, verdict.change_hash[:8]
    now = time.time()
    note = ""

    def result(decision, rule, reason, **who):
        return pol.Verdict(decision, rule, reason, verdict.label, digest, verdict.findings,
                           **who)

    request = session.requests.get(digest)
    if request and now - request.requested_at > policy.approval_ttl:
        note = f"Request {request.id} lapsed without being used. "
        request = None
    if request and timer > request.timer:
        # The approver was shown how long the change can stay unconfirmed.
        return result("deny", "timer-differs",
                      f"Request {request.id} was made with a rollback timer of "
                      f"{request.timer} seconds, and that is what the approver is shown. "
                      f"Retry the identical call, with that timer or a shorter one.")
    if request:
        try:
            record = st.read_approval(request.id) or {}
        except OSError as error:
            st.audit("approval-unreadable", request=request.id, hash=change,
                     router=plan.router, note=str(error))
            return result("deny", "approval-unreadable",
                          f"Holddown cannot read the record of request {request.id} "
                          f"({error.strerror}). This is a fault in the Holddown installation, "
                          f"not in the change: do not retry, tell the human.")
        status = record.get("status")
        if record.get("nonce") != request.nonce:
            note = f"The record of request {request.id} is missing or was altered. "
            request = None
        elif status in ("approved", "denied"):
            alone = str(record.get("alone") or "")
            msg = signing.message(digest, request.nonce, status, plan.router, plan.diff,
                                  alone)
            signer = signing.verify(policy.allowed_signers, msg, record.get("signature"))
            solo = policy.four_eyes and pol.same_person(session.user, signer)
            if signer is None:
                st.audit("approval-rejected", request=request.id, hash=change,
                         router=plan.router, note="no valid signature from an allowed signer")
                note = (f"The answer on file for request {request.id} was not signed by an "
                        f"allowed signer, so it does not count. ")
                request = None
            elif status == "approved" and solo and not (alone and policy.break_glass):
                # Four eyes: the person the agent works for cannot be the one who approves.
                st.audit("approval-rejected", request=request.id, hash=change,
                         router=plan.router, approver=signer,
                         note="signed by the requester; another approver is needed")
                note = (f"Request {request.id} was approved by {signer}, who is also the "
                        f"person this agent works for, and this policy wants a second "
                        f"person. That approval does not count. ")
                request = None
            elif status == "approved":
                del session.requests[digest]
                record.update(status="used", used_at=now, approver=signer)
                st.write_approval(request.id, record)
                if solo:
                    session.notices.append(st.audit(
                        "break-glass", request=request.id, hash=change, router=plan.router,
                        approver=signer, reason=alone))
                    return result("allow", "approved-break-glass",
                                  f"request {request.id} approved by {signer} alone: {alone}",
                                  request=request.id, approver=f"{signer}!break-glass")
                return result("allow", "approved-by-human",
                              f"request {request.id} approved by {signer}",
                              request=request.id, approver=signer)
            else:
                return result("deny", "denied-by-human",
                              f"{signer} denied this change (request {request.id}). "
                              f"Do not retry it.")

    if request is None:
        request = st.Request(secrets.token_hex(16), now, timer)
        session.requests[digest] = request
        st.write_approval(request.id, {
            "id": request.id, "hash": digest, "nonce": request.nonce, "status": "pending",
            "requested_at": now, "proxy_pid": os.getpid(), "router": plan.router,
            "label": verdict.label, "findings": list(verdict.findings),
            "requester": session.user, "four_eyes": policy.four_eyes,
            "timer_seconds": timer,
            "diff": plan.diff, "config_text": plan.config_text})
        session.notices.append(st.audit("approval-requested", request=request.id,
                                        hash=change, router=plan.router))
    who = ("Ask the human to have another approver" if policy.four_eyes
           else "Ask the human to")
    return result("deny", "approval-required",
                  f"{verdict.reason} {note}{who} review and run "
                  f"`holddown approve {request.id}` in their own terminal, then retry the "
                  f"identical call within {policy.approval_ttl // 60} minutes of the first "
                  f"refusal. You cannot approve it yourself.")


LOOKS = 5           # tries at looking at a router after a timer, before giving up
LOOK_AGAIN = 60     # seconds between two tries


async def rolled_back(upstream, policy, session, router, pending):
    """Ask the router, with a new dry run of the change, whether it rolled back an
    unconfirmed change; returns "rolled-back", "still-in-place", "unclear", or "unseen" when
    the router could not be asked and it will be tried again. Another commit
    on a router can confirm a pending one, so the timer running out does not say that the
    change is gone."""
    a = policy.adapter_for(router)
    try:
        async with st.reserved(session.pending, router):    # not into an agent's commit
            reply = await upstream.call_tool(policy.commit, {**pending.args, a.dry_run: True})
        state, note = pol.rollback_state(a, pending, _text(reply))
    except Exception as error:      # noqa: BLE001  the upstream is gone or answers badly
        state, note = "unseen", f"the dry run could not be made: {error}"
    if state == "unseen" and pending.looks + 1 < LOOKS:
        # Not looked at is not the same as not rolled back. The commit stays on record,
        # which keeps other commits off the router, and the look is tried again.
        pending.looks, pending.look_at = pending.looks + 1, time.time() + LOOK_AGAIN
        session.pending[router] = pending
        st.audit("look-failed", router=router, hash=pending.change_hash[:8],
                 owner=pending.user, attempt=pending.looks, note=note)
        return "unseen"
    state = "unclear" if state == "unseen" else state
    session.notices.append(st.audit(
        "timer-expired", router=router, hash=pending.change_hash[:8], state=state,
        owner=pending.user,
        note=note or {"rolled-back": "a dry run of the change shows its diff again",
                      "still-in-place": "a dry run of the change changes nothing"}[state]))
    if state == "still-in-place":
        session.alerts.append(
            f"Holddown: the timer of the unconfirmed change on {router} ran out, but "
            f"{router} still holds the change: it was not rolled back. Something else "
            f"made it permanent, without the check and the confirm. Tell the human "
            f"now.")
    elif state == "unclear":
        session.alerts.append(
            f"Holddown: the timer of the unconfirmed change on {router} ran out, and "
            f"Holddown could not tell whether {router} rolled it back ({note}). Tell "
            f"the human, and look at {router} with a show command.")
    return state


async def look_after_timers(upstream, policy, session):
    """Look at every router whose unconfirmed commit has outlived its timer and the grace
    period, tell who has to be told, and return {router: state}."""
    states = {}
    for router, pending in session.expire(policy.grace).items():
        states[router] = await rolled_back(upstream, policy, session, router, pending)
    await tell_people(policy, session)
    return states


async def tell_people(policy, session):
    """Send the notices that have come up to whoever the policy names. What was sent, and
    what could not be, goes to the audit log."""
    notices, session.notices[:] = list(session.notices), []
    for record in notices if policy.notify else ():
        sent = await policy.notify.send(record)
        if sent:
            name, errors = sent
            st.audit("notify-failed" if errors else "notified", notice=name,
                     router=record.get("router"), **({"note": "; ".join(errors)}
                                                     if errors else {}))


async def refresh_inventory(policy, source):
    """Read the inventory again if it is due. A failure is logged and leaves every router
    production until a later read succeeds."""
    inventory = policy.inventory
    if inventory is None or not inventory.stale():
        return
    if source is None and not inventory.direct:      # its MCP server could not be started
        return
    if await inventory.refresh(source):
        st.audit("inventory-loaded", source=inventory.settings.get("source"),
                 routers=len(inventory.facts))
    else:
        st.audit("inventory-unavailable", source=inventory.settings.get("source"),
                 note=inventory.error)


def build(upstream, policy, session, source=None):
    """`source` is the MCP session to the inventory's server, when the policy has one."""
    server = Server("holddown")
    s = policy.server       # what is the same for every router; a router's adapter has the rest

    schemas = {}        # tool name -> the input schema the upstream declares

    async def upstream_tools():
        listed = await upstream.list_tools()
        schemas.clear()
        schemas.update({t.name: t.inputSchema or {} for t in listed.tools})
        return listed.tools

    @server.list_tools()
    async def list_tools():
        known = policy.read | policy.command | {policy.commit, policy.confirm}
        return [told(t) for t in await upstream_tools()
                if t.name in known and t.name not in policy.hidden]

    def told(tool):
        """A command tool with the command rules added to its description, so that an
        agent knows them before its first call and not from a refusal. The upstream's
        own description does not know what Holddown, or the router on this path, will
        not take."""
        if tool.name not in policy.command:
            return tool
        kinds = policy.adapters()
        if len(kinds) == 1:
            rules = f"Through Holddown: {next(iter(kinds.values())).command_refusal}"
        else:
            # The rules are those of the router a command is for.
            def routers(a):
                mine = sorted(r for r, its in policy.platforms.items() if its is a)
                return ", ".join(mine) or "every other router"
            rules = "Through Holddown, by the kind of router:" + "".join(
                f"\n- {name} ({routers(a)}): {a.command_refusal}"
                for name, a in sorted(kinds.items()))
        return tool.model_copy(update={
            "description": f"{tool.description}\n\n{rules}" if tool.description else rules})

    watchers = set()    # tasks that wait for a timer to run out

    async def bgp_sessions(router):
        """{neighbour: Established} on a router, read with the adapter's own command; None
        when that cannot be done."""
        a = policy.adapter_for(router)
        try:
            reply = await upstream.call_tool(policy.raw["tools"]["command"][0],
                                             {a.router: router, a.command: a.bgp_command})
        except Exception:               # noqa: BLE001  the upstream is gone or answers badly
            return None
        text = _text(reply)
        if reply.isError or text.lstrip().startswith(a.failure_prefixes):
            return None
        return a.bgp_states(text)

    async def expire():
        return await look_after_timers(upstream, policy, session)

    async def tell():
        await tell_people(policy, session)

    async def watch(router, pending):
        """Look at the router when the timer has run out, also if the agent has gone
        quiet by then."""
        await asyncio.sleep(max(0, pending.deadline + policy.grace(router) - time.time()) + 1)
        now = session.pending.get(router)
        if now is not None and now.token == pending.token:
            await expire()

    @server.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        args = arguments or {}
        await refresh_inventory(policy, source)
        await expire()
        alerts = [types.TextContent(type="text", text=alert) for alert in session.alerts]
        session.alerts.clear()
        try:
            content = await forward(name, args)
        except Refused as refusal:
            await tell()
            raise Refused("\n\n".join([str(refusal), *(alert.text for alert in alerts)])) from None
        await tell()
        if isinstance(content, tuple):
            return [*content[0], *alerts], content[1]
        return [*content, *alerts]

    async def forward(name, args):
        if name != policy.commit:
            return await judged(name, args)
        # One call of the commit tool per router at a time, from any proxy: the call is
        # judged against the unconfirmed commits on record, and the one before it has to
        # have written its own first.
        router = str(args.get(s.router, ""))
        try:
            async with st.reserved(session.pending, router):
                return await judged(name, args)
        except st.Busy:
            reason = (f"Another commit or dry run is being made on {router} right now, and "
                      f"it has not finished within {st.RESERVE_WAIT} seconds. Nothing was "
                      f"sent to {router}. Try the identical call again in a moment.")
            st.audit("decision", tool=name, routers=[router], label=policy.label(router),
                     verdict="deny", rule="router-busy", reason=reason, hash="", findings=[],
                     command=None, dry_run=bool(args.get(s.dry_run)))
            raise Refused(f"Holddown refused this call (router-busy). {reason}") from None

    async def judged(name, args):
        verdict = pol.decide(policy, session, name, args)
        if not schemas:
            await upstream_tools()
        extra = pol.undeclared(schemas.get(name), args)
        if extra and verdict.decision != "deny":
            declared = ", ".join(sorted(schemas[name].get("properties") or {})) or "none"
            verdict = pol.Verdict(
                "deny", "unknown-argument",
                f"{name} does not declare the argument(s) {', '.join(extra)}, so Holddown "
                f"will not forward them. Declared arguments: {declared}.",
                verdict.label, verdict.change_hash)
        if verdict.decision == "ask":
            verdict = _approval_gate(verdict, session.plans[verdict.change_hash], session,
                                     policy, s.timer_seconds * int(args.get(s.timer) or 0))
        routers = pol.routers_of(s, args)
        st.audit("decision", tool=name, routers=routers, label=verdict.label,
                 verdict=verdict.decision, rule=verdict.rule, reason=verdict.reason,
                 hash=verdict.change_hash[:8], findings=list(verdict.findings),
                 command=args.get(s.command), dry_run=bool(args.get(s.dry_run)))
        if verdict.decision != "allow":
            raise Refused(f"Holddown refused this call ({verdict.rule}). {verdict.reason}")
        if name not in (policy.commit, policy.confirm):
            return await sent(name, args, verdict, s)
        # A commit or a confirm that was allowed is for a router whose platform is known.
        return await sent(name, args, verdict, policy.adapter_for(args.get(s.router, "")))

    async def sent(name, args, verdict, a):
        """Forward a call that was allowed, and keep the record of what it did. `a` is
        the adapter of the router a commit or a confirm is for, and the server for any
        other call."""
        if name == policy.commit and a.comment and not args.get(a.dry_run):
            tag = pol.commit_tag(verdict.change_hash, session.user, verdict.request,
                                 verdict.approver)
            args = {**args, a.comment: f"{args.get(a.comment) or ''} {tag}".strip()}
        router = args.get(a.router, "")
        watched = bool(name in (policy.commit, policy.confirm) and a.bgp_command
                       and policy.bgp_check and verdict.label == "production")
        before = None
        if watched and name == policy.commit and not args.get(a.dry_run):
            before = await bgp_sessions(router)     # to see afterwards what the change cost
        held = session.pending.get(router) if watched and name == policy.confirm else None
        if held and (held.expect or any((held.bgp_before or {}).values())):
            # A look by the agent says that it looked, not what it saw. Before a confirm
            # the proxy reads the BGP sessions itself.
            now = await bgp_sessions(router)
            problems = pol.state_problems(held, now)
            st.audit("state-checked", router=router, hash=held.change_hash[:8],
                     before=held.bgp_before, now=now, expect=held.expect, problems=problems)
            if problems:
                left = max(0, int(held.deadline - time.time()))
                raise Refused(
                    f"Holddown refused this call (state-not-reached). The BGP sessions of "
                    f"{router} are not what this change means them to be: "
                    f"{'; '.join(problems)}. A session can take a minute to come up: look "
                    f"again and call {policy.confirm} again. {router} rolls back by itself "
                    f"in {left} seconds if the change is not confirmed by then; if the "
                    f"sessions do not get there, let it, and tell the human.")
        result = await upstream.call_tool(name, args)
        text = _text(result)
        content = list(result.content)
        failed = bool(result.isError) or text.lstrip().startswith(a.failure_prefixes)

        if name == policy.commit:
            router, digest = args.get(a.router, ""), verdict.change_hash
            if args.get(a.dry_run) and text.startswith(a.dry_run_ok):
                diff = a.diff_of(text)
                plan = st.Plan(router, diff, a.findings(diff, policy.mgmt(router)),
                               args.get(a.config, ""))
                session.plans[digest] = plan
                st.audit("plan-recorded", router=router, hash=digest[:8],
                         findings=list(plan.findings))
                # The findings are known now, so say now what the commit will meet.
                content.append(types.TextContent(
                    type="text", text=pol.forecast(policy, router, plan.findings)))
            elif not args.get(a.dry_run) and text.startswith(a.commit_ok):
                plan, differs = session.plans.pop(digest, None), ""
                if plan is not None:
                    session.used.add(digest)
                    differs = pol.commit_differs(a, plan, a.committed_diff(text),
                                                 policy.mgmt(router))
                timer = args.get(a.timer)
                if timer:
                    again = {key: args[key] for key in (a.router, a.config, a.format)
                             if key and key in args}
                    expect, wide = (a.bgp_expect(plan.diff) if watched and plan
                                    else ({}, False))
                    pending = session.pending[router] = st.Pending(
                        digest, time.time() + a.timer_seconds * int(timer), differs=differs,
                        args=again, diff=plan.diff if plan else None,
                        bgp_before=before, expect=expect, wide=wide, user=session.user)
                    task = asyncio.create_task(watch(router, pending))
                    watchers.add(task)
                    task.add_done_callback(watchers.discard)
                st.audit("committed", router=router, hash=digest[:8], label=verdict.label,
                         request=verdict.request, approver=verdict.approver,
                         **{a.timer: timer})
                if differs:
                    # The rules and the approver judged the dry run's diff. This is not it.
                    session.notices.append(st.audit(
                        "commit-differs", router=router, hash=digest[:8], note=differs,
                        timer=timer, planned=plan.diff, committed=a.committed_diff(text)))
                    after = (f"Holddown will not confirm it, and {router} rolls back by "
                             f"itself when the timer runs out." if timer else
                             f"It was committed without a timer, so it stays on {router}.")
                    content.append(types.TextContent(type="text", text=(
                        f"Holddown: what {router} changed is not what the dry run showed "
                        f"({differs}). {after} Tell the human; do not commit again before "
                        f"they have looked.")))
        elif name in policy.command and not failed:
            for router in pol.answered(a, args, text):
                waiting = session.pending.get(router)
                if waiting and not waiting.checked and waiting.user == session.user:
                    waiting.checked = True
                    session.pending[router] = waiting      # written back: it may be on disk
                    st.audit("post-check", router=router, command=args.get(a.command))
        elif name == policy.confirm and text.startswith(a.confirm_ok):
            done = session.pending.pop(args.get(a.router, ""), None)
            st.audit("confirmed", router=args.get(a.router),
                     hash=done.change_hash[:8] if done else "")

        if result.isError:
            raise Refused(text or "upstream error")
        # An upstream that declares an output schema also returns structured content, and
        # the agent's client checks the reply against that schema.
        if result.structuredContent is not None:
            return content, result.structuredContent
        return content

    return server


def upstream_command(policy):
    """How to start the policy's upstream server, and the function that expands ~ in its
    paths."""
    up = policy.upstream
    expand = lambda value: str(Path(value).expanduser()) if value.startswith("~") else value  # noqa: E731
    params = StdioServerParameters(
        command=expand(up["command"]), args=[expand(a) for a in up.get("args", [])],
        cwd=expand(up["cwd"]) if up.get("cwd") else None,
        env={**os.environ, **{k: str(v) for k, v in (up.get("env") or {}).items()}})
    return params, expand


async def sweep():
    """`holddown sweep`: look at the routers whose unconfirmed commits have outlived their
    timers, with no agent connected. Meant for cron or a systemd timer, once a minute, as
    the user the proxies run as. Returns (states, waiting): what was found per router, and
    how many unconfirmed commits still have time."""
    policy = pol.load()
    st.context["by"] = "sweep"
    session = st.Session(pending=st.DiskPending(policy.scope))
    if not session.due(policy.grace):
        return {}, len(session.pending)     # the usual case: the upstream is not started
    params, _ = upstream_command(policy)
    async with contextlib.AsyncExitStack() as stack:
        errlog = stack.enter_context(open(st.state_dir() / "upstream.log", "a"))
        read, write = await stack.enter_async_context(stdio_client(params, errlog=errlog))
        upstream = await stack.enter_async_context(ClientSession(read, write))
        await upstream.initialize()
        states = await look_after_timers(upstream, policy, session)
    return states, len(session.pending)


USER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")


async def run(user=""):
    policy = pol.load()
    if user and not USER_NAME.fullmatch(user):
        raise SystemExit("holddown: --user takes a name of letters, digits and . _ @ -")
    if policy.four_eyes and not user:
        raise SystemExit("holddown: this policy has four_eyes, so the proxy has to be told "
                         "who the agent works for: holddown proxy --user NAME")
    if user:
        st.context["user"] = user
    params, expand = upstream_command(policy)
    async with contextlib.AsyncExitStack() as stack:
        errlog = stack.enter_context(open(st.state_dir() / "upstream.log", "a"))
        read, write = await stack.enter_async_context(stdio_client(params, errlog=errlog))
        upstream = await stack.enter_async_context(ClientSession(read, write))
        await upstream.initialize()
        source = None
        if policy.inventory is not None and policy.inventory.direct:
            await refresh_inventory(policy, None)
        elif policy.inventory is not None:
            # The inventory's MCP server runs next to the upstream. The agent cannot reach
            # it: the proxy lists and forwards the upstream's tools only.
            # If it cannot be started, the proxy still runs, with every router production.
            settings = policy.inventory.settings
            try:
                sot = StdioServerParameters(
                    command=expand(settings["command"]),
                    args=[expand(a) for a in settings.get("args", [])],
                    env=policy.inventory.environment())
                sread, swrite = await stack.enter_async_context(
                    stdio_client(sot, errlog=errlog))
                source = await stack.enter_async_context(ClientSession(sread, swrite))
                await asyncio.wait_for(source.initialize(), 60)
            except Exception as error:  # noqa: BLE001  whatever went wrong, fail closed
                source = None
                st.audit("inventory-unavailable", source=settings.get("source"),
                         note=f"could not start its MCP server: {type(error).__name__}: {error}")
            await refresh_inventory(policy, source)
        # Unconfirmed commits are kept on disk, so that they hold across agent connections.
        # So are dry-run plans and approval requests, per person: a reconnect goes on where
        # the connection dropped.
        mine = (policy.scope, user)
        session = st.Session(
            user=user, pending=st.DiskPending(policy.scope),
            plans=st.DiskRecords("plans", mine, st.Plan, policy.plan_ttl),
            requests=st.DiskRecords("requests", mine, st.Request, policy.approval_ttl))
        server = build(upstream, policy, session, source)
        st.audit("proxy-started", upstream=params.command)
        async with stdio_server() as (aread, awrite):
            await server.run(aread, awrite, server.create_initialization_options())


def main(user=""):
    asyncio.run(run(user))


if __name__ == "__main__":
    main()
