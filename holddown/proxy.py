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


def _approval_gate(verdict, plan, session, policy):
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
                    st.audit("break-glass", request=request.id, hash=change,
                             router=plan.router, approver=signer, reason=alone)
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
        request = st.Request(secrets.token_hex(16), now)
        session.requests[digest] = request
        st.write_approval(request.id, {
            "id": request.id, "hash": digest, "nonce": request.nonce, "status": "pending",
            "requested_at": now, "proxy_pid": os.getpid(), "router": plan.router,
            "label": verdict.label, "findings": list(verdict.findings),
            "requester": session.user, "four_eyes": policy.four_eyes,
            "diff": plan.diff, "config_text": plan.config_text})
        st.audit("approval-requested", request=request.id, hash=change, router=plan.router)
    who = ("Ask the human to have another approver" if policy.four_eyes
           else "Ask the human to")
    return result("deny", "approval-required",
                  f"{verdict.reason} {note}{who} review and run "
                  f"`holddown approve {request.id}` in their own terminal, then retry the "
                  f"identical call within {policy.approval_ttl // 60} minutes of the first "
                  f"refusal. You cannot approve it yourself.")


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
    a = policy.adapter

    schemas = {}        # tool name -> the input schema the upstream declares

    async def upstream_tools():
        listed = await upstream.list_tools()
        schemas.clear()
        schemas.update({t.name: t.inputSchema or {} for t in listed.tools})
        return listed.tools

    @server.list_tools()
    async def list_tools():
        known = policy.read | policy.command | {policy.commit, policy.confirm}
        return [t for t in await upstream_tools()
                if t.name in known and t.name not in policy.hidden]

    @server.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        args = arguments or {}
        await refresh_inventory(policy, source)
        for router in session.expire():
            st.audit("timer-expired", router=router,
                     note="unconfirmed change; the router was left to roll back by itself")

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
                                     policy)
        routers = pol.routers_of(a, args)
        st.audit("decision", tool=name, routers=routers, label=verdict.label,
                 verdict=verdict.decision, rule=verdict.rule, reason=verdict.reason,
                 hash=verdict.change_hash[:8], findings=list(verdict.findings),
                 command=args.get(a.command), dry_run=bool(args.get(a.dry_run)))
        if verdict.decision != "allow":
            raise Refused(f"Holddown refused this call ({verdict.rule}). {verdict.reason}")

        if name == policy.commit and a.comment and not args.get(a.dry_run):
            tag = pol.commit_tag(verdict.change_hash, session.user, verdict.request,
                                 verdict.approver)
            args = {**args, a.comment: f"{args.get(a.comment) or ''} {tag}".strip()}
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
                    session.pending[router] = st.Pending(
                        digest, time.time() + a.timer_seconds * int(timer), differs=differs)
                st.audit("committed", router=router, hash=digest[:8], label=verdict.label,
                         request=verdict.request, approver=verdict.approver,
                         **{a.timer: timer})
                if differs:
                    # The rules and the approver judged the dry run's diff. This is not it.
                    st.audit("commit-differs", router=router, hash=digest[:8], note=differs,
                             planned=plan.diff, committed=a.committed_diff(text))
                    after = (f"Holddown will not confirm it, and {router} rolls back by "
                             f"itself when the timer runs out." if timer else
                             f"It was committed without a timer, so it stays on {router}.")
                    content.append(types.TextContent(type="text", text=(
                        f"Holddown: what {router} changed is not what the dry run showed "
                        f"({differs}). {after} Tell the human; do not commit again before "
                        f"they have looked.")))
        elif name in policy.command and not failed:
            for router in routers:
                if router in session.pending and not session.pending[router].checked:
                    session.pending[router].checked = True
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
    up = policy.upstream
    expand = lambda value: str(Path(value).expanduser()) if value.startswith("~") else value  # noqa: E731
    params = StdioServerParameters(
        command=expand(up["command"]), args=[expand(a) for a in up.get("args", [])],
        cwd=expand(up["cwd"]) if up.get("cwd") else None,
        env={**os.environ, **{k: str(v) for k, v in (up.get("env") or {}).items()}})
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
        server = build(upstream, policy, st.Session(user=user), source)
        st.audit("proxy-started", upstream=params.command)
        async with stdio_server() as (aread, awrite):
            await server.run(aread, awrite, server.create_initialization_options())


def main(user=""):
    asyncio.run(run(user))


if __name__ == "__main__":
    main()
