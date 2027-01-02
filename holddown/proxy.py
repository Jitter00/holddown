"""Holddown MCP proxy: sits between an agent and an upstream MCP server, or several
(holddown/upstreams.py).

    agent --stdio--> holddown.proxy --stdio--> upstream (for example junos-mcp-server)

Every tools/call is decided by holddown.policy.decide() before it is forwarded.
"""
import asyncio
import contextlib
import dataclasses
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from . import (
    adapters,
    events,
    filters,
    impact,
    ledger,
    notify,
    policy_use,
    redact,
    signing,
    slack,
    witness,
)
from . import effects as fx
from . import journal as jn
from . import policy as pol
from . import record as rec
from . import state as st
from . import upstreams as ups
from . import writes as wr

WAIT_STEP = 1       # seconds between two looks at a request that is waited for


class Refused(Exception):
    """Raised to hand the agent a refusal; the SDK turns it into an isError result."""


def _text(result):
    return "\n".join(c.text for c in result.content if getattr(c, "text", None))


def _reworded(policy, impact, request, changes, findings):
    """The impact analysis of a new approval request in a model's words, where the policy
    asks for that: {"model", "text"}, or None. `changes` is [(router, diff)]: the model is
    sent what Holddown read out of each diff, not the diff. What it could not write goes
    to the log."""
    if not policy.reword or not impact:
        return None
    from . import reword
    effects = []
    for router, diff in changes:
        a = policy.adapter_for(router)
        effects.append((router, a.effects(diff, policy.mgmt(router)) if a.effects else None))
    from . import effects as fx
    context = reword.context(policy.topology, effects, findings,
                             [(router, fx.values(diff)) for router, diff in changes])
    text, why = reword.ask(policy.reword, impact, context)
    st.audit("impact-summary", request=request, model=policy.reword.model,
             **({"note": why} if why else {"characters": len(text)}))
    return {"model": policy.reword.model, "text": text} if text else None


def _approval_gate(verdict, plan, session, policy, timer=0, members=None, change=None,
                   parts=None):
    """Turn an `ask` verdict into allow (signed approval, used once) or a refusal.

    The request's nonce, router and diff come from this proxy's memory, never from the
    approval file, so a signature only counts for the request this session issued. Every
    request has its own id and its own file: asking again for the same change, from this
    session or another, gets a new id, so an old approval is never mistaken for a new one.
    """
    digest, short = verdict.change_hash, verdict.change_hash[:8]
    now = time.time()
    note = ""

    def result(decision, rule, reason, **who):
        return pol.Verdict(decision, rule, reason, digest, verdict.findings,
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
            st.audit("approval-unreadable", request=request.id, hash=short,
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
            behalf = str(record.get("on_behalf_of") or "")
            msg = signing.message(digest, request.nonce, status, plan.router,
                                  policy.redact.text(plan.diff),
                                  alone, plan.reason, plan.evidence, plan.note,
                                  plan.summary, plan.affected, plan.expected, behalf,
                                  impact=plan.impact or None)
            # An answer given in Slack is signed by the Slack service in an approver's
            # name: from here on it is that approver's answer, or nobody's.
            signer = slack.answered_by(policy.slack, signing.verify(
                policy.allowed_signers, msg, record.get("signature")), behalf)
            solo = ((policy.four_eyes or verdict.four_eyes)
                    and pol.same_person(session.user, signer))
            if signer is None:
                st.audit("approval-rejected", request=request.id, hash=short,
                         router=plan.router, note="no valid signature from an allowed signer")
                note = (f"The answer on file for request {request.id} was not signed by an "
                        f"allowed signer, so it does not count. ")
                request = None
            elif status == "approved" and solo and not (alone and policy.break_glass):
                # Four eyes: the person the agent works for cannot be the one who approves.
                st.audit("approval-rejected", request=request.id, hash=short,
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
                        "break-glass", request=request.id, hash=short, router=plan.router,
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
        waiting = _waiting(session, policy, now, digest)
        if len(waiting) >= policy.max_open:
            # Each request is a person's time, and a pile of them hides the one that
            # matters: an agent gets no more than the policy's count at once.
            st.audit("too-many-requests", hash=short, router=plan.router,
                     waiting=waiting)
            return result("deny", "too-many-requests",
                          f"{verdict.reason} {note}No approval request was made: "
                          f"{len(waiting)} requests of this agent are waiting for an "
                          f"answer already ({', '.join(waiting)}), and this policy lets "
                          f"an agent have {policy.max_open} at a time. Ask the human to "
                          f"answer those, or retry when one has lapsed "
                          f"({policy.approval_ttl // 60} minutes after it was made).")
        request = st.Request(secrets.token_hex(16), now, timer)
        session.requests[digest] = request
        reworded = _reworded(policy, plan.impact, request.id,
                             parts or [(plan.router, plan.diff)], verdict.findings)
        st.write_approval(request.id, {
            "id": request.id, "hash": digest, "nonce": request.nonce, "status": "pending",
            "requested_at": now, "proxy_pid": os.getpid(), "router": plan.router,
            "findings": list(verdict.findings), **policy.origin,
            "requester": session.user, "four_eyes": policy.four_eyes or verdict.four_eyes,
            "timer_seconds": timer,
            # What an approver is shown and signs, and Slack with them: without the
            # secrets in it. The agent's own text is the change the hash is of.
            "diff": policy.redact.text(plan.diff), "config_text": plan.config_text,
            **({"reason": plan.reason} if plan.reason else {}),
            **({"evidence": plan.evidence} if plan.evidence else {}),
            **({"validator": plan.note} if plan.note else {}),
            **({"summary": plan.summary} if plan.summary else {}),
            **({"affected": plan.affected} if plan.affected else {}),
            **({"expected_down": plan.expected} if plan.expected else {}),
            **({"impact": plan.impact} if plan.impact else {}),
            # A model's wording of the impact: shown for its lines, not signed, not for the agent.
            **({"impact_summary": reworded} if reworded else {}),
            **({"change": change} if change else {}),
            **({"change_set": members} if members else {})})
        session.notices.append(st.audit(
            "approval-requested", request=request.id, hash=digest[:8], router=plan.router,
            **({"reason": plan.reason} if plan.reason else {}),
            **({"summary": plan.summary} if plan.summary else {}),
            **({"change": change["name"]} if change else {})))
    who = ("Ask the human to have another approver" if policy.four_eyes or verdict.four_eyes
           else "Ask the human to")
    where = ("answer it in Slack or run" if policy.slack else "run")
    return result("deny", "approval-required",
                  f"{verdict.reason} {note}{who} review and {where} "
                  f"`holddown approve {request.id}` in their own terminal, then retry the "
                  f"identical call within {policy.approval_ttl // 60} minutes of the first "
                  f"refusal. You cannot approve it yourself."
                  + ("" if pol.WAIT in policy.hidden else
                     f" {pol.WAIT} tells you when request {request.id} is answered."))


def _waiting(session, policy, now, but):
    """The ids of this agent's approval requests that nobody has answered and that have
    not lapsed, leaving out the one for the change `but`, which is about to be replaced.
    A record that cannot be read counts: it is not known to be answered."""
    waiting = []
    for digest in list(session.requests):
        try:
            request = session.requests[digest]
        except KeyError:
            continue
        if digest == but or now - request.requested_at > policy.approval_ttl:
            continue
        try:
            record = st.read_approval(request.id) or {}
        except OSError:
            record = {"status": "pending"}
        if record.get("status") == "pending":
            waiting.append(request.id)
    return waiting


def _set_gate(verdict, session, policy, timer):
    """The approval gate for the commit of a change set. One request and one signature
    are for the whole set: what is signed is the set's hash and the diff of every member,
    under its router's name and in commit order, with the sessions the set is held to, as
    this proxy recorded them."""
    change_set = session.sets[verdict.change_set]
    whole = st.Plan(", ".join(change_set.routers), change_set.text("diff"),
                    change_set.findings, change_set.text("config_text"),
                    reason=change_set.reason, evidence=change_set.evidence,
                    note=change_set.note, summary=change_set.summary,
                    affected=change_set.affected, expected=change_set.expected,
                    impact=pol.set_impact(policy, change_set))
    on_file = pol.read_change(policy, change_set.change)[0] if change_set.change else None
    request = ({"name": change_set.change, "summary": (on_file or {}).get("summary", "")}
               if change_set.change else None)
    members = [{"router": m["router"], "findings": list(m["findings"])} for m in change_set.members]
    answer = _approval_gate(verdict, whole, session, policy, timer, members, request,
                            [(m["router"], m["diff"]) for m in change_set.members])
    return dataclasses.replace(answer, change_set=change_set.hash)


# The most BGP sessions whose received routes the dry run reads on one router.
MOST_PEERS = 16

def impact_of(policy, changes, state=None):
    """See policy.impact_record."""
    return pol.impact_record(policy, changes, state)


def _in_set(value):
    """The change set of a verdict or an unconfirmed commit, as a field for an audit
    line; nothing where there is none."""
    return {"change_set": value.change_set[:8]} if value.change_set else {}


LOOKS = 5           # tries at looking at a router after a timer, before giving up
PROBES = 3          # tries at reaching a member of a change set before its confirm
PROBE_AGAIN = 5     # seconds between two tries
LOOK_AGAIN = 60     # seconds between two tries


def origin(change):
    """The approval and the reason of an unconfirmed commit, or of a verdict, as fields of
    an audit record: a person who is told of it can find what was approved."""
    return {key: value for key in ("request", "approver", "reason")
            if (value := getattr(change, key, "")) and not (
                key == "reason" and isinstance(change, pol.Verdict))}


def why_not(pending):
    """Why an unconfirmed change was not confirmed, for the person who is told."""
    return pending.why or ("the agent did not confirm it" if pending.checked else
                           "the agent did not look at the router and confirm it")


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
                 owner=pending.user, attempt=pending.looks, note=note, **_in_set(pending))
        return "unseen"
    state = "unclear" if state == "unseen" else state
    session.notices.append(st.audit(
        "timer-expired", router=router, hash=pending.change_hash[:8], state=state,
        owner=pending.user, **_in_set(pending), why=why_not(pending), told=pending.told,
        **origin(pending), **({"failed": pending.failed} if pending.failed else {}),
        note=note or {"rolled-back": "a dry run of the change shows its diff again",
                      "still-in-place": "a dry run of the change changes nothing"}[state]))
    if state == "still-in-place" and pending.failed:
        session.alerts.append(
            f"Holddown: the {pending.failed} of the change on {router} ended in an error, "
            f"but {router} holds the change and does not roll it back. It was not checked "
            f"and confirmed as it should be, and may not be saved. Tell the human now.")
    elif state == "still-in-place":
        session.alerts.append(
            f"Holddown: the timer of the unconfirmed change on {router} ran out, but "
            f"{router} still holds the change: it was not rolled back. Something else "
            f"made it permanent, or this software release does not undo such a change. It "
            f"is there without the check and the confirm. Tell the human now.")
    elif state == "unclear":
        session.alerts.append(
            f"Holddown: the timer of the unconfirmed change on {router} ran out, and "
            f"Holddown could not tell whether {router} rolled it back ({note}). Tell "
            f"the human, and look at {router} with a show command.")
    return state


async def look_after_timers(upstream, policy, session):
    """Look at every router whose unconfirmed commit has outlived its timer and the grace
    period, tell who has to be told, and return {router: state}."""
    states, expired = {}, session.expire(policy.grace)
    for router, pending in expired.items():
        states[router] = await rolled_back(upstream, policy, session, router, pending)
    sets = {}
    for router, pending in expired.items():
        if pending.change_set:
            sets.setdefault(pending.change_set, {})[router] = pending
    for key, members in sets.items():
        set_ended(session, key, members, states)
    await tell_people(policy, session)
    return states


def set_ended(session, key, members, states):
    """Tell of a change set that was not confirmed once, when the last of its members has
    been looked at: their timers do not run out in the same second. What is known by then
    is kept with the members that are left."""
    ended = {}
    for router, pending in members.items():
        ended.update(pending.ended)
        if states[router] != "unseen":
            ended[router] = [states[router], why_not(pending), pending.told]
    left = [(router, pending) for router, pending in list(session.pending.items())
            if pending.change_set == key]
    for router, pending in left:
        pending.ended = {**pending.ended, **ended}
        session.pending[router] = pending
    gone = {router: rest for router, (state, *rest) in ended.items() if state == "rolled-back"}
    if left or not gone:
        return
    reasons = {}
    for router, (why, _) in gone.items():
        reasons.setdefault(why, []).append(router)
    first = next(iter(members.values()))
    session.notices.append(st.audit(
        "change-set-failed", change_set=key[:8], router=", ".join(gone),
        owner=first.user, **origin(first), told=all(told for _, told in gone.values()),
        why="; ".join(f"{', '.join(routers)}: {why}" for why, routers in reasons.items())))


async def watch_inherited(upstream, policy, session, now=time.time):
    """Look after the unconfirmed commits a proxy finds on disk when it starts: those of an
    earlier proxy (an agent that reconnected) or of another user's. The proxy that made one
    was watching its timer; without this, nobody would look at the router until the next
    tool call, and a commit the router did not roll back would go untold till then."""
    async def one(router, pending):
        grace = policy.grace(router)
        if grace is None:
            return                      # another policy's router
        await asyncio.sleep(max(0, pending.deadline + grace - now()) + 1)
        current = session.pending.get(router)
        if current is not None and current.token == pending.token:
            await look_after_timers(upstream, policy, session)

    await asyncio.gather(*(one(router, pending)
                           for router, pending in list(session.pending.items())))


def _detail(policy, record):
    """What `holddown show` prints for the request of an `approval-requested` record, when
    the policy wants it in the message. Nothing if it cannot be made: the message without
    it still names the request."""
    if not policy.notify.detail or record.get("event") != "approval-requested":
        return ""
    from . import cli  # cli starts the proxy, so it is not imported at the top
    try:
        # Without its title and "asked by": the notice it goes into says both.
        return cli.described(st.read_approval(record.get("request", ""))).split("\n\n", 1)[-1]
    except Exception:       # noqa: BLE001
        return ""


async def tell_people(policy, session):
    """Send the notices that have come up to whoever the policy names. What was sent, and
    what could not be, goes to the audit log. What is due in the source of truth is done
    first: it can fail, which is told as well."""
    await ledger.settle(policy, session)
    notices, session.notices[:] = list(session.notices), []
    for record in notices if policy.notify else ():
        sent = await policy.notify.send(record, _detail(policy, record))
        if sent:
            name, errors = sent
            st.audit("notify-failed" if errors else "notified", notice=name,
                     router=record.get("router"), **({"note": "; ".join(errors)}
                                                     if errors else {}))
    await write_journal(policy, session)


def keep_journal(policy, session):
    """Have the records that end a change kept for the journal, where the policy has one,
    and those of a change set noted for what follows it in the source of truth."""
    def keep(record):
        if policy.journal and jn.entry(record):
            session.outcomes.append(record)
        ledger.heard(policy.scope, record)
    st.listener = keep


async def write_journal(policy, session):
    """Write how changes ended to the source of truth. A failure goes to the audit log and
    nowhere else: the change has ended, whatever becomes of its entry."""
    outcomes, session.outcomes[:] = list(session.outcomes), []
    if not policy.journal or not outcomes:
        return
    errors = await asyncio.gather(*map(policy.journal.write, outcomes))
    for record, error in zip(outcomes, errors, strict=True):
        st.audit("journal-failed" if error else "journaled", router=record["router"],
                 hash=record.get("hash", ""), source=policy.journal.source,
                 **({"note": error} if error else {}))


async def refresh_inventory(policy, source, fresh=False):
    """Read the inventory again if it is due. For a call that needs it `fresh` that is
    unless a read has begun since the call came in: calls that wait together share one.
    A failure is logged and leaves the facts last read in use."""
    if policy.inventory is None:
        return
    since = time.time() if fresh else None
    async with policy.inventory.lock:
        await _refresh_inventory(policy, source, since)


async def _refresh_inventory(policy, source, since):
    inventory = policy.inventory
    if not inventory.stale(since=since):
        return
    if source is None and not inventory.direct:      # its MCP server could not be started
        return
    if await inventory.refresh(source):
        # On the record at every read, so that a person sees it before a change is refused.
        differs = sorted(r for r in policy.platforms if pol.platform_mismatch(policy, r))
        st.audit("inventory-loaded", source=inventory.settings.get("source"),
                 routers=len(inventory.facts),
                 **({"platform_mismatch": differs} if differs else {}))
    else:
        st.audit("inventory-unavailable", source=inventory.settings.get("source"),
                 note=inventory.error)
    if inventory.wants_topology:
        if inventory.topology_error:
            st.audit("topology-unavailable", source=inventory.settings.get("source"),
                     note=inventory.topology_error)
        else:
            policy.topology = inventory.topology
            st.audit("topology-loaded", source=inventory.settings.get("source"),
                     routers=len(policy.topology.sites), links=len(policy.topology.links),
                     **({"note": f"{len(inventory.left_out)} links left out: "
                                 + "; ".join(inventory.left_out[:20])}
                        if inventory.left_out else {}))


def build(upstream, policy, session, source=None):
    """`source` is the MCP session to the inventory's server, when the policy has one."""
    server = Server("holddown")
    upstream = ups.single(upstream, policy)
    s = policy.server       # what is the same for every router; a router's adapter has the rest
    st.scrubber = policy.redact
    keep_journal(policy, session)

    schemas = {}        # tool name -> the input schema the upstream declares

    async def upstream_tools():
        listed = await upstream.list_tools()
        schemas.clear()
        schemas.update({t.name: t.inputSchema or {} for t in listed.tools})
        return listed.tools

    @server.list_tools()
    async def list_tools():
        known = policy.read | policy.command | {policy.commit, policy.confirm}
        listed = [told(t) for t in await upstream_tools()
                  if t.name in known and t.name not in policy.hidden]
        # Holddown's own tools, where the agent has the commit and the confirm tool.
        if {policy.commit, policy.confirm} <= {t.name for t in listed}:
            listed += [t for t in [*own_tools(), *records.tools()]
                       if t.name not in policy.hidden]
            listed += [template_tool(t) for t in await upstream_tools()
                       if t.name == policy.template and t.name not in policy.hidden]
        return listed

    # What an agent may give the template tool besides the template: what the commit tool
    # takes with a dry run, and what a change set takes.
    WITH_TEMPLATE = (pol.REASON, pol.EVIDENCE, pol.SUMMARY, pol.AFFECTED, pol.EXPECTED)
    WITH_SET = ("change", "established", "reachable", "prefixes",
                *(("brings_up", "retires") if policy.writes else ()),
                *(("reservation",) if policy.writes and policy.writes.reserves else ()))
    # Those of them that make a set of one router worth making.
    ALONE = {"change", "brings_up", "retires", "reservation"}

    def template_tool(tool):
        """The upstream's template tool as it is through Holddown: it renders and
        dry-runs, and commits nothing."""
        t, mine = s.template, {"type": "string"}
        properties = {
            t.content: mine, t.variables: mine, s.router: mine,
            **({s.routers: {"type": "array", "items": mine}} if s.routers else {}),
            **({s.format: mine} if s.format else {})}
        upstream_properties = (tool.inputSchema or {}).get("properties") or {}
        properties = {name: upstream_properties.get(name, schema)
                      for name, schema in properties.items()}
        return tool.model_copy(update={
            "description": (
                f"Render a template with its variables and dry-run the result. Through "
                f"Holddown this tool commits nothing, whatever {t.apply} says. For one "
                f"router the reply is the dry run of the rendered configuration: commit "
                f"that configuration with {policy.commit}. For two or more routers the "
                f"reply is a change set of one member per router, in the order given: "
                f"commit it with {pol.SET_COMMIT} and confirm it with {pol.SET_CONFIRM}. "
                f"It also takes what {pol.SET_TOOL} takes for a set "
                f"({', '.join(WITH_SET)}) and `{pol.REASON}` with what goes with it. "
                f"Without a router it renders and shows the configuration."),
            "inputSchema": {"type": "object", "required": [t.content, t.variables],
                            "properties": properties}})

    def own_tools():
        change = {"type": "object", "required": [s.router, s.config], "properties": {
            name: {"type": "string"} for name in (s.router, s.config, s.format) if name}}
        session_ = {"type": "object", "required": [s.router, "neighbor"], "properties": {
            s.router: {"type": "string"}, "neighbor": {"type": "string"}}}
        name_ = {"type": "string", "description": f"The id {pol.SET_TOOL} returned."}
        return [
            types.Tool(
                name=pol.SET_TOOL,
                description=(
                    f"Make a change set: changes on two or more routers that belong "
                    f"together (both ends of a link, say). Holddown dry-runs every change "
                    f"and records the set; nothing is committed. A human approves the set "
                    f"as one, seeing every router's diff. {pol.SET_COMMIT} then commits "
                    f"every member, and {pol.SET_CONFIRM} confirms them all or none; what "
                    f"is not confirmed rolls back by itself. The routers of a set can be of "
                    f"different kinds, and each is in the set once. Do not commit a member with "
                    f"{policy.commit}."),
                inputSchema={"type": "object", "required": ["changes"], "properties": {
                    pol.REASON: {"type": "string", "description": pol.REASON_HELP},
                    pol.EVIDENCE: evidence_schema(),
                    **impact_schema(),
                    pol.EXPECTED: {
                        "type": "object",
                        "description": "By router of the set: " + pol.EXPECTED_HELP},
                    "reachable": {
                        "type": "object",
                        "description": "What has to answer a ping before the set is "
                                       "confirmed, by router of the set to ping from: a "
                                       "list of IPv4 addresses, or of {address, source} "
                                       "to ping from one of the router's own addresses "
                                       "(loopback to loopback, say). Holddown pings "
                                       "itself. Use it for what the set is meant to keep "
                                       "or make reachable between its routers."},
                    "prefixes": {
                        "type": "object",
                        "description": "What has to be in a routing table before the set "
                                       "is confirmed, by router of the set: a list of "
                                       "IPv4 prefixes, or of {prefix, next_hop} where "
                                       "the next hop matters. Holddown reads the table "
                                       "itself, for that exact prefix."},
                    **({"brings_up": {
                        "type": "array", "maxItems": wr.MOST, "items": {"type": "string"},
                        "description": f"Links that {policy.writes.source} has as planned "
                                       f"and this set brings up, each by one end on a "
                                       f"router of the set: router:interface, with the "
                                       f"interface's name in {policy.writes.source}. "
                                       f"Holddown finds the planned cables and circuits "
                                       f"of the link and sets them live once the set is "
                                       f"confirmed. A human always approves such a set. "
                                       f"Hold it to a check that shows the link works "
                                       f"(`established`, `reachable`)."}}
                       if policy.writes else {}),
                    **records.set_properties(),
                    "change": {
                        "type": "string",
                        "description": "The change request this set is for, such as "
                                       "CR-1234, where a person has put one on file. "
                                       "Holddown then holds the set to what that file "
                                       "says: its routers, its checks and its timer."},
                    "changes": {"type": "array", "minItems": 1, "items": change,
                                "description": f"One entry per router, in the order to "
                                               f"commit them (the router farthest from "
                                               f"you first), with the arguments "
                                               f"{policy.commit} takes for it."},
                    "established": {
                        "type": "array", "items": session_,
                        "description": "BGP sessions that have to be Established before "
                                       "the set is confirmed: a router of the set and the "
                                       "neighbour's address as that router knows it. Give "
                                       "both ends of a session between two routers of the "
                                       "set. Holddown reads the sessions itself."}}}),
            types.Tool(
                name=pol.WAIT,
                description=(
                    "Wait for a person's answer to an approval request. Call it with the "
                    "request id from an approval-required refusal. It returns as soon as "
                    "the request is approved or denied, or has lapsed, and after "
                    f"{policy.approval_wait} seconds when it is still waiting: then call "
                    "it again. After an approval, retry the identical commit call; this "
                    "tool commits nothing."),
                inputSchema={"type": "object", "required": ["request"], "properties": {
                    "request": {"type": "string", "description":
                                "The request id from the refusal."}}}),
            types.Tool(
                name=pol.SET_COMMIT,
                description=(
                    f"Commit a change set made with {pol.SET_TOOL}. Holddown holds every "
                    f"router of the set, commits the members in the set's order, each "
                    f"with a rollback timer it sizes itself, and stops at the first one "
                    f"that fails; what was committed then rolls back by itself."),
                inputSchema={"type": "object", "required": ["change_set"], "properties": {
                    "change_set": name_,
                    "timer_seconds": {
                        "type": "integer",
                        "description": "A longer rollback timer than the one Holddown "
                                       "works out, in seconds, a whole number of minutes. "
                                       "Leave it out unless the checks need more time."}}}),
            types.Tool(
                name=pol.SET_CONFIRM,
                description=(
                    f"Confirm a change set committed with {pol.SET_COMMIT}, once every "
                    f"router is checked with a show command. Holddown reaches every "
                    f"router and reads its BGP sessions first, and confirms every member, "
                    f"or none when one of them cannot be."),
                inputSchema={"type": "object", "required": ["change_set"],
                             "properties": {"change_set": name_}}),
        ]

    OURS = {pol.REASON, pol.EVIDENCE, pol.SUMMARY, pol.AFFECTED, pol.EXPECTED}

    def reason_is_ours(schema):
        """Whether `reason` and `evidence` on the commit tool are Holddown's arguments:
        they are, unless the upstream's own tool declares one of those names."""
        return not OURS & set((schema or {}).get("properties") or {})

    def impact_schema(lead=""):
        return {pol.SUMMARY: {"type": "string", "description": lead + pol.SUMMARY_HELP},
                pol.AFFECTED: {"type": "array", "maxItems": pol.AFFECTED_MAX,
                               "items": {"type": "string"},
                               "description": lead + pol.AFFECTED_HELP.format(
                                   most=pol.AFFECTED_MAX)}}

    def brief_of(args, why):
        """(the summary and what is affected, as given; why they cannot be taken)."""
        summary, affected = args.pop(pol.SUMMARY, None), args.pop(pol.AFFECTED, None)
        if summary is None and affected is None:
            return {}, ""
        if not why:
            return {}, (f"`{pol.SUMMARY}` and `{pol.AFFECTED}` go with a `{pol.REASON}`: "
                        f"give that too.")
        return ({"summary": (summary or "").strip(),
                 "affected": [one.strip() for one in affected or []]
                 if isinstance(affected, list) else affected},
                pol.impact_problem(summary, affected))

    def evidence_schema(lead=""):
        return {"type": "array", "maxItems": pol.EVIDENCE_MAX, "items": {
                    "type": "object",
                    "properties": {name: {"type": "string"} for name in (
                        s.router, "command", "shows",
                        *(("source", "query") if policy.events else ()))}},
                "description": lead + pol.evidence_help(policy)}

    async def read_evidence(name, claims, routers):
        """Run the command of each piece of evidence and look for its text in the
        output. What is found is what the approver is shown; a piece that is not there
        refuses the call, so a reason never reaches a person on evidence that Holddown
        could not see."""
        found = []
        for claim in claims:
            if "source" in claim:
                found.append(await read_event(name, claim, routers))
                continue
            router, command, shows = claim[s.router], claim["command"], claim["shows"].strip()
            a = policy.adapter_for(router)
            try:
                reply = await upstream.call_tool(policy.raw["tools"]["command"][0],
                                                 {a.router: router, a.command: command})
                text, failed = _text(reply), bool(reply.isError)
            except Exception as error:          # noqa: BLE001  the upstream is gone
                text, failed = type(error).__name__, True
            if failed or text.lstrip().startswith(a.failure_prefixes):
                st.audit("evidence-checked", router=router, command=command, shows=shows,
                         found=False, note="the command could not be run")
                refuse(name, "evidence-not-read",
                       f"Holddown could not run `{command}` on {router} to check your "
                       f"evidence ({notify._plain(text)}). Nothing was dry-run.", routers)
            # Looked for in the output as the agent may see it: a search of the secrets
            # in it would say whether a guess at one is right.
            lines = [notify._plain(line.strip(), 200)
                     for line in policy.redact.text(text).splitlines()
                     if shows.lower() in line.lower()][:pol.LINES_KEPT]
            st.audit("evidence-checked", router=router, command=command, shows=shows,
                     found=bool(lines), lines=lines)
            if not lines:
                refuse(name, "evidence-not-found",
                       f"`{command}` on {router} does not show \"{shows}\" on any line "
                       f"right now, so that is not evidence for this change. Nothing was "
                       f"dry-run. If what you saw is gone, the reason may be gone too: "
                       f"look again before you change anything, and tell the human if "
                       f"you are unsure.", routers)
            found.append({"router": router, "command": command, "shows": shows,
                          "lines": lines, "at": int(time.time())})
        return found

    async def read_event(name, claim, routers):
        """Run the query of a piece of evidence on the policy's source and keep what it
        returns. A query that returns nothing is not evidence, and refuses the call."""
        source, query = policy.events[claim["source"]], claim["query"].strip()
        try:
            lines = await events.read(source, query)
        except events.Unread as error:
            st.audit("evidence-checked", source=source.name, query=query, found=False,
                     note=f"the source could not be asked: {notify._plain(str(error))}")
            refuse(name, "evidence-not-read",
                   f"Holddown could not run your query on {source.name} to check your "
                   f"evidence ({notify._plain(str(error))}). Nothing was dry-run.", routers)
        total = len(lines)
        lines = [notify._plain(policy.redact.text(line.strip()), 300)
                 for line in lines[:pol.LINES_KEPT]]
        st.audit("evidence-checked", source=source.name, query=query, found=bool(lines),
                 lines=lines, total=total)
        if not lines:
            window = (f" in the last {source.minutes} minutes" if source.kind == "loki"
                      else " right now")
            refuse(name, "evidence-not-found",
                   f"Your query on {source.name} returns nothing{window}, so that is not "
                   f"evidence for this change. Nothing was dry-run. If what you saw is "
                   f"gone, the reason may be gone too: look again before you change "
                   f"anything, and tell the human if you are unsure.", routers)
        return {"source": source.name, "kind": source.kind, "query": query,
                "lines": lines, "total": total, "at": int(time.time())}

    async def validated(name, routers, findings, diff, why, proof, brief=None):
        """What the policy's validator says of a reason: its note when it accepts it.
        It is a program a person chose; it is given the change, the reason and the
        evidence as JSON, and refuses by exiting with another status than 0. One that
        cannot be run, or does not answer in time, refuses as well."""
        payload = json.dumps({
            "routers": list(routers), "findings": list(findings),
            "diff": policy.redact.text(diff), "reason": why, "evidence": proof,
            "user": session.user,
            **{key: value for key, value in (brief or {}).items() if value}}).encode()
        try:
            process = await asyncio.create_subprocess_exec(
                *policy.reason_validator, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            try:
                said, _ = await asyncio.wait_for(process.communicate(payload),
                                                 pol.VALIDATOR_SECONDS)
            except TimeoutError:
                process.kill()
                raise
            status = process.returncode
            note = notify._plain(said.decode(errors="replace"), 300)
        except (OSError, TimeoutError) as error:
            st.audit("reason-validator-failed", routers=list(routers),
                     note=type(error).__name__)
            refuse(name, "validator-failed",
                   f"This policy has a program that judges the reason for a change, and "
                   f"it could not be run or did not answer ({type(error).__name__}). This "
                   f"is a fault in the Holddown installation, not in the change: do not "
                   f"retry, tell the human.", routers)
        st.audit("reason-validated", routers=list(routers), accepted=status == 0,
                 note=note, reason=why)
        if status:
            refuse(name, "reason-rejected",
                   "The program this policy has to judge the reason for a change did "
                   "not accept yours" + (f": {note}" if note else ".")
                   + " The dry run is not on record. Do not reword the reason to get it "
                     "through: tell the human what you found.", routers)
        return note

    def told(tool):
        """A command tool with the command rules added to its description, so that an
        agent knows them before its first call and not from a refusal. The upstream's
        own description does not know what Holddown, or the router on this path, will
        not take."""
        if tool.name == policy.commit and reason_is_ours(tool.inputSchema):
            schema = dict(tool.inputSchema or {"type": "object"})
            schema["properties"] = {
                **(schema.get("properties") or {}),
                pol.REASON: {"type": "string",
                             "description": "Through Holddown: " + pol.REASON_HELP},
                pol.EVIDENCE: evidence_schema("Through Holddown, with the dry run: "),
                **impact_schema("Through Holddown, with the dry run: "),
                pol.EXPECTED: {"type": "object", "description":
                               "Through Holddown, with the dry run: " + pol.EXPECTED_HELP}}
            return tool.model_copy(update={"inputSchema": schema})
        if tool.name in policy.read and policy.redact.on:
            return tool.model_copy(update={"description": "\n\n".join(
                filter(None, [tool.description, "Through Holddown: " + redact.TOLD]))})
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
        if policy.redact.on:
            rules += " " + redact.TOLD
        return tool.model_copy(update={
            "description": f"{tool.description}\n\n{rules}" if tool.description else rules})

    watchers = set()    # tasks that wait for a timer to run out
    snapshots = {}      # router -> its baseline, read for a set before its first commit

    async def shown(router, command):
        """The output of a show command the proxy runs itself; None when it fails."""
        a = policy.adapter_for(router)
        try:
            reply = await upstream.call_tool(policy.raw["tools"]["command"][0],
                                             {a.router: router, a.command: command})
        except Exception:               # noqa: BLE001  the upstream is gone or answers badly
            return None
        text = _text(reply)
        if reply.isError or text.lstrip().startswith(a.failure_prefixes):
            return None
        return text

    async def findings_now(router, a, diff):
        """The findings of a dry run's diff. A prefix list that a filter on the loopback
        or a management port matches on decides who reaches the router, which the diff
        of a change to it does not say: the running configuration is read for it, and
        where that cannot be done the change counts as one to such a list."""
        found = a.findings(diff, policy.mgmt(router))
        if not a.filter_lists:
            return found
        changed, guarding, command = a.filter_lists
        names = changed(diff)
        if not names:
            return found
        text = await shown(router, command)
        try:
            guards = None if text is None else guarding(text, policy.mgmt(router))
        except Exception:               # noqa: BLE001  configuration the parser does not know
            guards = None
        hit = sorted(names if guards is None else names & guards)
        if not hit:
            return found
        st.audit("filter-list", router=router, lists=hit, read=guards is not None)
        return tuple(sorted({*found, "lockout.filter"}))

    async def witnessed(router, a, plan, digest):
        """Why the commit just made is not the change of its dry run, as the policy's
        witness saw it on the router itself; "" when it is, and when there is no
        witness for this router. A router that the witness cannot read is
        held back as one whose commit differs, unless the policy says otherwise."""
        if not (policy.witness and a.witness_command):
            return ""
        text = await witness.read(policy.witness, router, a.witness_command)
        problem = witness.differs(a, plan, text, policy.redact, policy.mgmt(router))
        st.audit("witness-read", router=router, hash=digest[:8],
                 read=text is not None, same=not problem, note=problem,
                 **({"witness": policy.redact.text(text)} if problem and text else {}))
        if text is None and not policy.witness_required:
            return ""
        return problem

    def read_vrfs(router, a):
        """The VRFs whose BGP sessions are read on a router, one command each: those the
        topology gives it, where the platform reads them one at a time."""
        if not (a.bgp_vrf_command and policy.topology):
            return []
        return policy.topology.vrfs(router)

    async def bgp_sessions(router):
        """{neighbour: Established} on a router, read with the adapter's own command, and
        for each VRF of the router in the topology with its VRF command (neighbours named
        address@VRF); None when any of that cannot be done."""
        a = policy.adapter_for(router)
        text = await shown(router, a.bgp_command)
        states = None if text is None else a.bgp_states(text)
        for vrf in read_vrfs(router, a):
            if states is None:
                break
            text = await shown(router, a.bgp_vrf_command(vrf))
            found = None if text is None else a.bgp_states(text)
            if found is None:
                return None
            states.update({fx.peer_key(peer, vrf): up for peer, up in found.items()})
        return states

    def held_expect(router, a, expect):
        """What a change means for the BGP neighbours of a router, without those in a VRF
        whose sessions are not read: nothing can be held of those."""
        if not a.bgp_vrf_command:
            return expect
        read = set(read_vrfs(router, a))
        return {peer: want for peer, want in expect.items()
                if "@" not in peer or peer.partition("@")[2] in read}

    def baseline_kinds(router):
        return [kind for kind in held_kinds(router) if kind != "bgp"]

    async def snapshot(router):
        """{kind: what the router shows now} for the kinds of the policy's baseline; a
        kind that cannot be read is None."""
        a, seen = policy.adapter_for(router), {}
        for kind in baseline_kinds(router):
            command, parse = a.baseline[kind]
            text = await shown(router, command)
            try:
                seen[kind] = None if text is None else parse(text)
            except Exception:           # noqa: BLE001  output the parser does not know
                seen[kind] = None
        return seen

    async def state_now(router, diff=None):
        """What a router shows now, for the impact analysis, the approver and the commit:
        {kind: states} for its BGP sessions, interfaces and OSPF neighbours, where the
        platform can read them; a kind that cannot be read is None. Nothing is refused
        here: the commit reads what it needs again. With the diff of a dry run, also what
        the impact analysis needs to judge that change: the members of the BGP groups it
        touches as a whole."""
        a, seen = policy.adapter_for(router), {}
        if a.bgp_command and a.bgp_states:
            seen["bgp"] = await bgp_sessions(router)
        for kind in ("interfaces", "ospf"):
            if kind not in a.baseline:
                continue
            command, parse = a.baseline[kind]
            text = await shown(router, command)
            try:
                seen[kind] = None if text is None else parse(text)
            except Exception:           # noqa: BLE001  output the parser does not know
                seen[kind] = None
        if a.igp:
            seen["igp"] = await igp_now(router, a)
        if diff is not None and a.effects:
            found = a.effects(diff, policy.mgmt(router))
            groups = await groups_now(router, a, found)
            if groups:
                seen["groups"] = groups
            routes = await routes_now(router, a, found)
            if routes:
                seen["routes_for"] = routes
            policies = await policies_now(router, a, found)
            if policies:
                seen["policies"] = policies
                routes = await policy_routes_now(router, a, policies)
                if routes:
                    seen["policy_routes"] = routes
            received = await received_now(router, a, found, seen)
            if received:
                seen.update(received)
        return seen

    async def received_now(router, a, found, seen):
        """The prefixes the router has from each BGP neighbour that matters to a multihop
        session the change takes down or resets: that session's, and those of the
        router's other Established sessions in its VRF, which may carry the same
        prefixes. {neighbour key: [prefix] or None}; empty when no such session is in the
        change, or the router has more than MOST_PEERS sessions up there."""
        topo, bgp = policy.topology, seen.get("bgp")
        if not (a.bgp_received and topo and bgp):
            return {}
        losing = set()
        for e in found:
            if e.kind in (fx.SESSION_DOWN, fx.SESSION_RESET):
                peers = [e.target]
            elif e.kind in (fx.GROUP_DOWN, fx.GROUP_RESET):
                peers = impact.group_members(seen and {router: seen}, router, e) or []
            else:
                continue
            for peer in peers:
                session = topo.session_for(router, peer, e.vrf)
                if session is not None and session.multihop:
                    losing.add((peer, e.vrf))
        if not losing:
            return {}
        vrfs = {vrf for _, vrf in losing}
        others = {(address, vrf) for key, up in bgp.items() if up
                  for address, vrf in [impact.address_vrf(key)] if vrf in vrfs}
        wanted = sorted(losing | others)
        if len(wanted) > MOST_PEERS:
            return {}
        # How many prefixes each sent, first: a full table is never fetched.
        counts = await counts_now(router, a, {vrf for _, vrf in wanted})
        if counts is None:
            return {}
        sizes = {key: counts.get(key) for key in (fx.peer_key(*one) for one in wanted)}
        if any(size is None or size > adapters.MOST_RECEIVED for size in sizes.values()):
            return {"received_counts": sizes}
        command, parse = a.bgp_received
        received = {}
        for address, vrf in wanted:
            if not adapters.ADDRESS.match(address) or (vrf and not adapters.VRF_NAME.match(vrf)):
                continue
            text = await shown(router, command(address, vrf))
            try:
                received[fx.peer_key(address, vrf)] = None if text is None else parse(text)
            except Exception:           # noqa: BLE001  output the parser does not know
                received[fx.peer_key(address, vrf)] = None
        return {"received": received}

    async def counts_now(router, a, vrfs):
        """{neighbour key: prefixes received} for the sessions up in these VRFs, from the
        BGP summary; None when it cannot be read. A platform whose command shows every
        VRF at once (SR Linux) is read once."""
        if not a.bgp_counts:
            return None
        command, parse = a.bgp_counts
        counts = {}
        everywhere = command("") == command("x")
        for vrf in sorted(vrfs) if not everywhere else [""]:
            if vrf and not adapters.VRF_NAME.match(vrf):
                return None
            text = await shown(router, command(vrf))
            try:
                found = None if text is None else parse(text)
            except Exception:           # noqa: BLE001  output the parser does not know
                found = None
            if found is None:
                return None
            counts.update(found if everywhere else
                          {fx.peer_key(peer, vrf): size for peer, size in found.items()})
        return counts

    async def routes_now(router, a, found):
        """The next hops in use now for each prefix whose static route the change removes:
        {prefix: [address], or False with no route, or None when not read}."""
        routes = {}
        for e in found:
            if e.kind != fx.STATIC or e.what != "removed":
                continue
            prefix = e.target.partition(" ")[0]
            if prefix in routes:
                continue
            routes[prefix] = None
            if not (a.route and adapters.PREFIX.match(prefix) and a.route_hops):
                continue
            command, parse = a.route[:2]
            text = await shown(router, command(prefix))
            try:
                routes[prefix] = None if text is None else parse(text, prefix)
            except Exception:           # noqa: BLE001  output the parser does not know
                routes[prefix] = None
        return routes

    async def policies_now(router, a, found):
        """What uses each routing policy the change touches: {name: [user] or None}. The
        running configuration is read once and only the uses are kept."""
        names = sorted({e.target for e in found if e.kind == fx.POLICY})
        if not names:
            return {}
        text = await shown(router, a.running) if a.running else None
        uses = {}
        graph = None
        if text is not None and a.policy_graph:
            try:
                graph = a.policy_graph(text)
            except Exception:           # noqa: BLE001  configuration the parser does not know
                graph = None
        for name in names:
            try:
                if text is None:
                    uses[name] = None
                elif graph is not None:
                    uses[name] = policy_use.summary(graph, name, text)
                else:
                    uses[name] = adapters.policy_uses(text, name)
            except Exception:           # noqa: BLE001
                uses[name] = None
        return uses

    async def policy_routes_now(router, a, policies):
        """The prefixes each BGP neighbour a changed policy is applied to passes through
        it: received from it (import) or advertised to it (export). {direction:
        {neighbour key: [prefix], None when not read, or a number when there are more
        than MOST_RECEIVED}}. Counted first, so that a full table is never fetched."""
        wanted = sorted({(use["direction"], use["peer"], use.get("vrf", ""))
                         for one in policies.values() if isinstance(one, dict)
                         for use in one.get("uses") or ()
                         if use["kind"] == policy_use.BGP and use["peer"]
                         and use["direction"] in (policy_use.IMPORT, policy_use.EXPORT)})
        if not wanted:
            return {}
        routes = {policy_use.IMPORT: {}, policy_use.EXPORT: {}}
        if len(wanted) > MOST_PEERS:
            for direction, address, vrf in wanted:
                routes[direction][fx.peer_key(address, vrf)] = None
            return routes
        imported = {vrf for direction, _, vrf in wanted if direction == policy_use.IMPORT}
        counts = await counts_now(router, a, imported) if imported else {}
        for direction, address, vrf in wanted:
            key = fx.peer_key(address, vrf)
            routes[direction][key] = None
            if not adapters.ADDRESS.match(address) or (vrf and not adapters.VRF_NAME.match(vrf)):
                continue
            if direction == policy_use.IMPORT:
                read, size = a.bgp_received, (counts or {}).get(key)
            else:
                read, size = a.bgp_advertised, None
                if a.bgp_sent:
                    command, parse = a.bgp_sent
                    text = await shown(router, command(address, vrf))
                    try:
                        size = None if text is None else parse(text)
                    except Exception:   # noqa: BLE001
                        size = None
            if not read or size is None:
                continue
            if size > adapters.MOST_RECEIVED:
                routes[direction][key] = size
                continue
            command, parse = read
            text = await shown(router, command(address, vrf))
            try:
                routes[direction][key] = None if text is None else parse(text)
            except Exception:           # noqa: BLE001
                routes[direction][key] = None
        return routes

    async def groups_now(router, a, found):
        """The members of each BGP group the change takes down or resets as a whole:
        {group@vrf: [neighbour] or None}. A name that cannot go into a command is not read."""
        groups = {}
        for e in found:
            if e.kind not in (fx.GROUP_DOWN, fx.GROUP_RESET) or not e.target:
                continue
            key = fx.peer_key(e.target, e.vrf)
            if key in groups:
                continue
            groups[key] = None
            if not (a.bgp_group and adapters.GROUP_NAME.match(e.target)
                    and (not e.vrf or adapters.VRF_NAME.match(e.vrf))):
                continue
            command, parse = a.bgp_group
            text = await shown(router, command(e.target, e.vrf))
            try:
                groups[key] = None if text is None else parse(text, e.target, e.vrf)
            except Exception:           # noqa: BLE001  output the parser does not know
                groups[key] = None
        return groups

    async def igp_now(router, a):
        """A router's IGP adjacencies, OSPF and IS-IS merged: {"interface neighbour":
        adjacent}; None when no protocol's table could be read."""
        merged, read = {}, False
        for command, parse in a.igp:
            text = await shown(router, command)
            try:
                found = None if text is None else parse(text)
            except Exception:           # noqa: BLE001  output the parser does not know
                found = None
            if found is not None:
                read = True
                merged.update(found)
        return merged if read else None

    async def state_problems(router, state, digest, **where):
        """What was up on a router at its dry run and is not now: [text]."""
        before = (state or {}).get(router)
        if not before:
            return []
        changed = impact.state_changes(before, await state_now(router))
        st.audit("state-compared", router=router, hash=digest[:8], changed=changed, **where)
        return changed

    async def diff_problem(router, args, judged, digest, **where):
        """Why the change in `args` would not make the diff that was judged, if the router
        were asked now: "" when it still would, or where the policy asks for no recheck.
        The change is dry-run again just before its commit; an approval is for a diff,
        and a configuration that moved since (another change, a person on the console)
        makes another one."""
        if not policy.recheck_diff:
            return ""
        a = policy.adapter_for(router)
        again = {key: args[key] for key in (a.router, a.config, a.format)
                 if key and key in args}
        try:
            reply = await upstream.call_tool(policy.commit, {**again, a.dry_run: True})
            text = _text(reply)
            now = (a.diff_of(text) if not reply.isError and text.startswith(a.dry_run_ok)
                   else None)
        except Exception:                   # noqa: BLE001  the upstream is gone or failed
            now = None
        problem = pol.diff_moved(judged, now)
        st.audit("diff-rechecked", router=router, hash=digest[:8], moved=bool(problem),
                 **({"problem": problem} if problem else {}), **where)
        return problem

    def diff_refusal(problems, again):
        return Refused(
            f"Holddown refused this call (config-changed). The change was dry-run again "
            f"just before its commit, and the router no longer gives the diff that was "
            f"judged (and shown to the approver, where it needs one): "
            f"{'; '.join(problems)}. The configuration has moved since the dry run: "
            f"another change was committed, or somebody configured the router. An approval "
            f"of another diff does not count, so nothing was committed. {again} to have "
            f"the change judged, and approved where it needs to be, as it stands now.")

    def inventory_refusal(moved, again, where=""):
        where = where or policy.inventory.settings.get("source")
        return Refused(
            f"Holddown refused this call (inventory-changed). The source of truth "
            f"({where}) says something else than when "
            f"this change was judged (and shown to the approver, where it needs one): "
            f"{'; '.join(moved)}. Nothing was committed. Tell the human what changed; "
            f"{again} to have it judged again.")

    def state_refusal(changed, again):
        return Refused(
            f"Holddown refused this call (state-changed). The network is not what it was "
            f"at the dry run, when this change was judged (and shown to the approver, "
            f"where it needs one): {'; '.join(changed)}. A judgement or an approval of "
            f"another network does not count, so nothing was committed. Tell the human "
            f"what changed; {again} to have it judged again.")

    async def snapshot_before(router, digest):
        """The baseline of a router just before a commit. A kind that cannot be read
        stops the commit: afterwards nobody could say what the change cost."""
        seen = await snapshot(router)
        unread = [pol.THINGS[kind] for kind, states in seen.items() if states is None]
        st.audit("baseline-read", router=router, hash=digest[:8],
                 kinds={kind: len(states) for kind, states in seen.items()
                        if states is not None}, unread=unread)
        if unread:
            raise Refused(
                f"Holddown refused this call (baseline-unread). Before a commit Holddown "
                f"reads the {', '.join(unread)} of {router}, to hold the change to them "
                f"afterwards, and it could not. Nothing was sent to {router}. Try once "
                f"more; if it fails again, tell the human.")
        return seen

    async def baseline_problems(router, held):
        """Why a router is not in the state it was in before its unconfirmed change,
        but for what the change was approved to take down."""
        if not held.before:
            return []
        now = await snapshot(router)
        problems = pol.baseline_problems(held.before, now, held.expected, policy.routes_drop)
        st.audit("baseline-checked", router=router, hash=held.change_hash[:8],
                 expected=held.expected, problems=problems, **_in_set(held))
        return problems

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
        # A change is judged, shown and committed on what the source of truth says now.
        await refresh_inventory(policy, source, fresh=name in (
            policy.commit, pol.SET_TOOL, pol.SET_COMMIT, policy.template or policy.commit))
        await expire()
        alerts = [types.TextContent(type="text", text=alert) for alert in session.alerts]
        session.alerts.clear()
        try:
            content = await forward(name, args)
        except Refused as refusal:
            await tell()
            words, hidden = policy.redact.counted(
                "\n\n".join([str(refusal), *(alert.text for alert in alerts)]))
            redacted(name, args, hidden)
            raise Refused(words) from None
        await tell()
        structured = None
        if isinstance(content, tuple):
            content, structured = content
        # Everything a router said leaves here, whichever tool it came through and
        # whether it was a command or an RPC: this is where its secrets are taken out.
        out, hidden = [], 0
        for block in [*content, *alerts]:
            if isinstance(block, types.TextContent):
                text, count = policy.redact.counted(block.text)
                block, hidden = block.model_copy(update={"text": text}), hidden + count
            elif policy.redact.on:
                continue        # an image, a resource: not something Holddown can read
            out.append(block)
        if structured is not None:
            structured, count = policy.redact.value(structured)
            hidden += count
        redacted(name, args, hidden)
        return out if structured is None else (out, structured)

    def redacted(name, args, count):
        """On the record: that a reply had secrets in it, never what they were."""
        if count:
            st.audit("redacted", tool=name, routers=pol.routers_of(s, args), count=count)

    async def wait_for_answer(name, args):
        """Tell the agent when one of its approval requests is answered. It is told what
        is on file; whether an approval counts is decided at the retry, as before."""
        rid = str(args.get("request") or "").strip()
        asked = next((r for r in session.requests.values() if r.id == rid), None)
        started, state, who = time.time(), "unknown", ""
        while asked:
            record = st.read_approval(rid) or {}
            state, who = record.get("status") or "pending", notify._plain(
                record.get("approver") or "somebody", 60)
            if state != "pending":
                break
            if time.time() - asked.requested_at > policy.approval_ttl:
                state = "lapsed"
                break
            if time.time() - started >= policy.approval_wait:
                break
            await asyncio.sleep(WAIT_STEP)
        st.audit("approval-waited", request=rid, state=state,
                 seconds=round(time.time() - started))
        text = {
            "approved": f"Request {rid} has an approval on file, by {who}. Retry the "
                        f"identical commit call now; Holddown checks the approval then.",
            "denied": f"Request {rid} was denied by {who}. Do not retry the change. Tell "
                      f"the human it was denied.",
            "lapsed": f"Request {rid} lapsed without an answer. If the change is still "
                      f"wanted, retry the identical commit call: it gets a new request.",
            "pending": f"Request {rid} is still waiting for an answer. Call {name} again "
                       f"to go on waiting.",
        }.get(state, f"Request {rid} is not one this connection is waiting on: it was "
                     f"used, or replaced by a newer one, or never made here. Retry the "
                     f"identical commit call to see where the change stands.")
        return [types.TextContent(type="text", text=text)]

    async def forward(name, args, alone=True):
        """`alone` is False for the dry run of a member of a change set."""
        own = {pol.SET_TOOL: make_set, pol.SET_COMMIT: commit_set, pol.SET_CONFIRM: confirm_set,
               pol.WAIT: wait_for_answer, **records.handlers()}
        if s.read_only and name not in (policy.read | policy.command) - policy.hidden:
            # No tool of a change exists here, Holddown's own included.
            refuse(name, "read-only",
                   f"{name or 'This tool'} is not available: through Holddown the server "
                   f"{s.name} is read-only. It has no dry run and no commit that a router "
                   f"takes back by itself, so nothing can be configured through it. Do "
                   f"not look for another way to send the change; tell the human, who "
                   f"can put the router behind a server Holddown holds to its rules.",
                   pol.routers_of(s, args))
        if policy.template:
            own[policy.template] = from_template
        if name in own and name not in policy.hidden:
            return await own[name](name, args)
        if name != policy.commit:
            return await judged(name, args)
        why, claims, proof, brief = "", None, [], {}
        if not schemas:
            await upstream_tools()
        if OURS & set(args) and reason_is_ours(schemas.get(name)):
            args = dict(args)
            said = pol.REASON in args or pol.EVIDENCE not in args and bool(
                {pol.SUMMARY, pol.AFFECTED} & set(args))
            why, claims = args.pop(pol.REASON, ""), args.pop(pol.EVIDENCE, None)
            brief, brief_problem = brief_of(args, why)
            expected = args.pop(pol.EXPECTED, None)
            if expected is not None:
                brief_problem = brief_problem or pol.expected_problem(expected)
                if not brief_problem:
                    brief = {**brief, "expected": pol.expected_of(expected)}
            # What a change takes down can be said without a reason; the rest cannot.
            problem = ((pol.reason_problem(why) if said else
                        f"`{pol.EVIDENCE}` is what a `{pol.REASON}` rests on: give both."
                        if claims is not None else "")
                       or (claims is not None and pol.evidence_problem(policy, claims))
                       or brief_problem)
            if problem:
                refuse(name, "bad-argument", problem, [str(args.get(s.router, ""))])
            why = why.strip()
        why_problem = reason_refusal(args, why, alone, claims, brief)
        if why_problem:
            refuse(name, *why_problem)
        if claims:
            proof = await read_evidence(name, claims, [str(args.get(s.router, ""))])
        # One call of the commit tool per router at a time, from any proxy: the call is
        # judged against the unconfirmed commits on record, and the one before it has to
        # have written its own first.
        router = str(args.get(s.router, ""))
        try:
            async with st.reserved(session.pending, router):
                return await judged(name, args, alone, why, proof, brief)
        except st.Busy:
            reason = (f"Another commit or dry run is being made on {router} right now, and "
                      f"it has not finished within {st.RESERVE_WAIT} seconds. Nothing was "
                      f"sent to {router}. Try the identical call again in a moment.")
            st.audit("decision", tool=name, routers=[router], verdict="deny", rule="router-busy",
                     reason=reason, hash="", findings=[],
                     command=None, dry_run=bool(args.get(s.dry_run)))
            raise Refused(f"Holddown refused this call (router-busy). {reason}") from None

    def reason_refusal(args, why, alone, claims=None, brief=None):
        """(rule, reason, routers) when a call of the commit tool cannot go on
        for what it says, or does not say, about why; nothing otherwise. The reason
        belongs to the dry run: that is what the commit and the approver go by."""
        router = str(args.get(s.router, ""))
        a = policy.adapter_for(router)
        if a is None:
            return None
        if args.get(a.dry_run):
            if policy.reason_required and alone and not why:
                return ("reason-required",
                        f"This policy wants to know why a change on {router} "
                        f"is made. If a person asked for it through a change "
                        f"request, make it with {pol.SET_TOOL} and the request's name as "
                        f"`change`. If you decided on it yourself, dry-run it again with "
                        f"`{pol.REASON}`: what you saw and what the change is meant to do.",
                        [router])
            if (policy.evidence_required and alone and why
                    and not claims):
                return ("evidence-required",
                        f"For a change on {router} this policy takes a reason only "
                        f"with `{pol.EVIDENCE}`: show commands you have run, and the text "
                        f"in their output that the reason rests on. Holddown reads them "
                        f"itself.", [router])
            expected = (brief or {}).get("expected")
            if expected:
                problem = expected_refusal(router, expected)
                if problem:
                    return (*problem, [router])
            if (policy.summary_required and alone and why
                    and not ((brief or {}).get("summary") and (brief or {}).get("affected"))):
                return ("summary-required",
                        f"For a change on {router} this policy takes a reason only "
                        f"with `{pol.SUMMARY}` (what the change does) and "
                        f"`{pol.AFFECTED}` (the devices, sessions and services it could "
                        f"affect), for the human who approves it.", [router])
            return None
        if claims is not None or brief:
            return ("bad-argument",
                    f"`{pol.EVIDENCE}`, `{pol.SUMMARY}`, `{pol.AFFECTED}` and "
                    f"`{pol.EXPECTED}` go with the dry run of a change, where Holddown "
                    f"records them. Commit without them.", [router])
        plan = session.plans.get(pol.change_hash(a, router, args))
        if why and plan is not None and why != plan.reason:
            return ("reason-differs",
                    f"The dry run of this change on {router} was made with "
                    + (f"another `{pol.REASON}`" if plan.reason else f"no `{pol.REASON}`")
                    + f", and the reason is recorded with the dry run. Commit without "
                      f"`{pol.REASON}`, or dry-run the change again with the one you mean.",
                    [router])
        return None

    def held_kinds(router):
        """The kinds of state a change on this router is held to by what the proxy
        reads itself: the policy's baseline, where the platform can be read for it, and
        the BGP sessions."""
        a = policy.adapter_for(router)
        if a is None:
            return []
        return [*(["bgp"] if watched_on(a) else []),
                *(kind for kind in policy.baseline if kind in a.baseline)]

    def expected_refusal(router, expected):
        """(rule, reason) when a change cannot say that it takes these things down."""
        held = held_kinds(router)
        loose = [kind for kind in expected if kind not in held]
        if loose:
            return ("bad-argument",
                    f"`{pol.EXPECTED}` names {', '.join(loose)}, and Holddown does not "
                    f"hold a change on {router} to "
                    + ("that" if len(loose) == 1 else "those")
                    + (f": it reads {', '.join(held)} there." if held else
                       ": it reads nothing of the kind there.")
                    + " Leave out what is not read.")
        fixed = [peer for peer in expected.get("bgp", ())
                 if peer in policy.established.get(router, ())]
        if fixed:
            return ("contradicts-check",
                    f"The policy's standing checks hold every change on {router} to the "
                    f"BGP session with {', '.join(fixed)} being Established, and a change "
                    f"cannot set that aside. {pol.CLASH}")
        return None

    def hold_to_inventory(name, args):
        """Refuse the commit of one change that the source of truth would now have judged
        otherwise than at its dry run. Before the approval is used, so that the answer
        says what changed."""
        router = args.get(s.router, "")
        a = policy.adapter_for(router) if isinstance(router, str) else None
        if (policy.inventory is None or name != policy.commit or a is None
                or args.get(a.dry_run)):
            return
        digest = pol.change_hash(a, router, args)
        plan = session.plans.get(digest)
        if plan is None or pol.set_member(session, router, digest):
            return
        moved = pol.inventory_moved(
            policy, plan.impact, impact_of(policy, [(router, plan.diff)], plan.state),
            [(router, plan.mgmt)])
        if moved:
            session.plans.pop(digest, None)
            session.requests.pop(digest, None)
            st.audit("decision", tool=name, routers=[router], verdict="deny",
                     rule="inventory-changed", reason="; ".join(moved),
                     hash=digest[:8], findings=list(plan.findings), command=None,
                     dry_run=False)
            raise inventory_refusal(moved, "dry-run the change again")

    async def judged(name, args, alone=True, why="", proof=(), brief=None):
        hold_to_inventory(name, args)
        verdict = pol.decide(policy, session, name, args)
        if verdict.decision != "deny" and name == policy.commit and verdict.rule != "dry-run":
            verdict = clock_checked(verdict)
        if not schemas:
            await upstream_tools()
        extra = pol.undeclared(schemas.get(name), args)
        if extra and verdict.decision != "deny":
            declared = ", ".join(sorted(schemas[name].get("properties") or {})) or "none"
            verdict = pol.Verdict(
                "deny", "unknown-argument",
                f"{name} does not declare the argument(s) {', '.join(extra)}, so Holddown "
                f"will not forward them. Declared arguments: {declared}.",
                verdict.change_hash)
        if verdict.decision != "deny" and policy.upstreams:
            problem = upstream.problem(name, args)
            if problem:
                verdict = pol.Verdict("deny", *problem, verdict.change_hash)
        if verdict.decision == "ask":
            verdict = _approval_gate(verdict, session.plans[verdict.change_hash], session,
                                     policy, s.timer_seconds * int(args.get(s.timer) or 0))
        routers = pol.routers_of(s, args)
        st.audit("decision", tool=name, routers=routers, verdict=verdict.decision,
                 rule=verdict.rule, reason=verdict.reason,
                 hash=verdict.change_hash[:8], findings=list(verdict.findings),
                 command=args.get(s.command), dry_run=bool(args.get(s.dry_run)),
                 **_in_set(verdict))
        if verdict.decision != "allow":
            raise Refused(f"Holddown refused this call ({verdict.rule}). {verdict.reason}")
        if name not in (policy.commit, policy.confirm):
            # A reply of one router is read as its own server writes it.
            one = policy.adapter_for(args.get(s.router)) if policy.upstreams else None
            return await sent(name, args, verdict, one or s)
        # A commit or a confirm that was allowed is for a router whose platform is known.
        a = policy.adapter_for(args.get(s.router, ""))
        if name == policy.confirm:
            async with acting:
                return await sent(name, args, verdict, a, alone)
        return await sent(name, args, verdict, a, alone, why, proof, brief)

    def watched_on(a):
        """Whether the proxy reads the BGP sessions of a router around a change."""
        return bool(a.bgp_command and policy.bgp_check)

    async def bgp_problems(router, held, down=()):
        """Why the BGP sessions of a router are not what its unconfirmed change means them
        to be; empty when they are, or when the change says nothing about them. A look by
        the agent says that it looked, not what it saw: before a confirm the proxy reads
        the sessions itself."""
        if not (held.expect or any((held.bgp_before or {}).values())):
            return []
        now = await bgp_sessions(router)
        problems = pol.state_problems(held, now, down)
        st.audit("state-checked", router=router, hash=held.change_hash[:8],
                 before=held.bgp_before, now=now, expect=held.expect, problems=problems,
                 **_in_set(held))
        return problems

    async def sessions_held(router, up, down, **where):
        """Why the BGP sessions of a router are not what a change is held to: `up` has to
        be Established and `down` may not be. Read by the proxy itself."""
        now = await bgp_sessions(router)
        problems = [f"{peer} is not Established, and has to be" for peer in up
                    if not (now or {}).get(peer)]
        problems += [f"{peer} is not down, and the change means it to be" for peer in down
                     if now is None or now.get(peer)]
        st.audit("sessions-checked", router=router, established=up, down=down, now=now,
                 problems=problems, **where)
        return problems

    async def probe_problems(router, pings, prefixes, **where):
        """Why a router does not reach what it has to, or does not have the routes it has
        to. The proxy pings and reads the routing table itself."""
        a, problems = policy.adapter_for(router), []
        for address, source in pings:
            text = await shown(router, a.ping(address, source)) if a and a.ping else None
            answered = None if text is None else adapters.ping_answered(text)
            start = f" from {source}" if source else ""
            if answered is None:
                problems.append(f"the ping to {address}{start} could not be run")
            elif not answered:
                problems.append(f"{address} does not answer a ping{start}")
        for prefix, hop in prefixes:
            text = await shown(router, a.route[0](prefix)) if a and a.route else None
            try:
                hops = None if text is None else a.route[1](text, prefix)
            except Exception:           # noqa: BLE001  output the parser does not know
                hops = None
            if hops is None:
                problems.append(f"the route to {prefix} could not be read")
            elif hops is False:
                problems.append(f"{prefix} is not in the routing table")
            elif hop and hop not in hops:
                problems.append(f"{prefix} is in the routing table with next hop "
                                f"{', '.join(hops) or 'none (connected)'}, not {hop}")
        st.audit("probes-checked", router=router, reachable=pings, prefixes=prefixes,
                 problems=problems, **where)
        return problems

    async def counters_of(router, name):
        """What an interface has counted and carries now ({"errors", "in_bps",
        "out_bps"}); None when it cannot be read."""
        a = policy.adapter_for(router)
        if a is None or not a.counters:
            return None
        text = await shown(router, a.counters[0](name))
        try:
            return None if text is None else a.counters[1](text, name)
        except Exception:               # noqa: BLE001  output the parser does not know
            return None

    async def counted_before(change_set):
        """{router: {interface: errors counted}} just before the first commit of a set
        whose change file allows its interfaces only so many new errors. One that cannot
        be read stops the commit: afterwards nobody could say which errors are new."""
        found, unread = {}, []
        for router, entries in change_set.interface_errors.items():
            for name, _ in entries:
                seen = await counters_of(router, name)
                if seen is None:
                    unread.append(f"{name} on {router}")
                else:
                    found.setdefault(router, {})[name] = seen["errors"]
        st.audit("counters-read", change_set=change_set.id, counted=found, unread=unread)
        if unread:
            raise Refused(
                f"Holddown refused this call (baseline-unread). Change request "
                f"{change_set.change} allows only so many new interface errors after the "
                f"commit, so Holddown reads the error counters before it, and it could "
                f"not read {', '.join(unread)}. Nothing was committed. Try once more; if "
                f"it fails again, tell the human: the change file may name an interface "
                f"the router does not have.")
        return found

    async def measure_problems(change_set):
        """{router: why it is not what the set's change file holds it to} for the OSPF
        neighbours that have to be Full, the errors its interfaces may have counted
        since the commit, and the traffic they may carry."""
        if not (change_set.ospf_full or change_set.interface_errors or change_set.traffic):
            return {}
        found = {}
        for router, peers in change_set.ospf_full.items():
            a = policy.adapter_for(router)
            text = await shown(router, a.ospf_full[0]) if a and a.ospf_full else None
            try:
                states = None if text is None else a.ospf_full[1](text)
            except Exception:           # noqa: BLE001  output the parser does not know
                states = None
            found[router] = (["the OSPF neighbours could not be read"] if states is None
                             else [f"the OSPF neighbour {peer} is not Full"
                                   for peer in peers if not states.get(peer)])
        seen = {}
        for router in dict.fromkeys([*change_set.interface_errors, *change_set.traffic]):
            problems = found.setdefault(router, [])
            for name in dict.fromkeys(
                    name for listed in (change_set.interface_errors, change_set.traffic)
                    for name, _ in listed.get(router, ())):
                seen[router, name] = await counters_of(router, name)
                if seen[router, name] is None:
                    problems.append(f"the counters of {name} could not be read")
            for name, most in change_set.interface_errors.get(router, ()):
                now = seen[router, name]
                before = change_set.counted.get(router, {}).get(name)
                if now is None:
                    continue
                if before is None:
                    problems.append(f"the errors of {name} were not read before the commit")
                elif now["errors"] - before > most:
                    new = now["errors"] - before
                    problems.append(
                        f"{name} has counted {new} new error{'s' if new != 1 else ''} "
                        f"since the commit, and {most or 'none'} "
                        f"{'are' if most != 1 else 'is'} allowed")
            for name, most in change_set.traffic.get(router, ()):
                now = seen[router, name]
                if now is not None and max(now["in_bps"], now["out_bps"]) > most:
                    problems.append(
                        f"the traffic on {name} is {now['in_bps']} bps in and "
                        f"{now['out_bps']} bps out, above {most} bps")
        st.audit("measures-checked", change_set=change_set.id,
                 ospf_full=change_set.ospf_full, interface_errors=change_set.interface_errors,
                 traffic=change_set.traffic,
                 seen={f"{router} {name}": now for (router, name), now in seen.items()},
                 problems={router: problems for router, problems in found.items()
                           if problems})
        return {router: problems for router, problems in found.items() if problems}

    # One confirm or one early rollback at a time in this proxy: the look at a change
    # when its checks are due does not run into the agent's confirm of it.
    acting = asyncio.Lock()

    async def change_problems(router, held):
        """Why one change on a router is not in the state it is held to: what its diff
        means for the BGP sessions, and the policy's standing checks."""
        a = policy.adapter_for(router)
        problems = []
        if held is not None and watched_on(a):
            problems += await bgp_problems(router, held, held.expected.get("bgp", ()))
        if held is not None:
            problems += await baseline_problems(router, held)
        standing = policy.established.get(router)
        if standing:
            problems += await sessions_held(router, standing, [])
        for where, (pings, prefixes) in pol.probed(policy, [router]).items():
            problems += await probe_problems(where, pings, prefixes)
        return problems

    async def roll_back(router, why, tell=True):
        """Have a router take its unconfirmed change back now, with the upstream's tool
        for that. Returns "" when it did, else why not: the change is then left to the
        router's own timer."""
        a, held = policy.adapter_for(router), session.pending.get(router)
        if held is None:
            return "its change is no longer waiting to be confirmed"
        note = ""
        try:
            if not schemas:
                await upstream_tools()
            has = policy.rollback in schemas and (
                not policy.upstreams or upstream.offered(policy.rollback, router))
            tool = policy.rollback if a.rollback_ok and has else ""
            if not tool:
                note = "its server has no tool that rolls a change back before its timer"
            else:
                args = {a.router: router}
                if a.comment and a.comment in (schemas[tool].get("properties") or {}):
                    args[a.comment] = ("checks not passed, rolled back "
                                       + pol.commit_tag(held.change_hash, session.user))
                async with st.reserved(session.pending, router):
                    result = await upstream.call_tool(tool, args)
                text = _text(result)
                if result.isError or not text.lstrip().startswith(a.rollback_ok):
                    note = " ".join(text.split())[:300] or "the rollback failed"
        except Exception as error:      # noqa: BLE001  busy, or the upstream is gone
            note = f"{type(error).__name__}: {error}"
        if note:
            st.audit("rollback-failed", router=router, hash=held.change_hash[:8], note=note,
                     why=why, **_in_set(held))
            return note
        session.pending.pop(router, None)
        record = st.audit("rolled-back-now", router=router, hash=held.change_hash[:8],
                          owner=held.user, why=why, **origin(held), **_in_set(held))
        if tell:
            session.notices.append(record)
        return ""

    def not_confirmed(router, why, **fields):
        """Keep with an unconfirmed change why it is not confirmed so far, for the person
        who is told if it ends that way. Returns it, None when there is none."""
        held = session.pending.get(router)
        if held is not None:
            held.why = why
            for name, value in fields.items():
                setattr(held, name, value)
            session.pending[router] = held      # written back: it may be on disk
        return held

    def unreachable(routers, when):
        """Have a person told, once for each change, that Holddown cannot reach these
        routers while their change is not confirmed: there may be time to act."""
        new = [router for router in routers
               if (held := session.pending.get(router)) is not None and not held.lost]
        for router in new:
            not_confirmed(router, f"Holddown could not reach {router} {when}", lost=True)
        if new:
            held = session.pending[new[0]]
            session.notices.append(st.audit(
                "router-unreachable", router=", ".join(new), hash=held.change_hash[:8],
                owner=held.user, when=when, left=max(map(left_of, new)),
                **origin(held), **({"failed": held.failed} if held.failed else {}),
                **_in_set(held)))

    async def lost(router, when):
        """Whether a router with an unconfirmed change cannot be reached; if so, a person
        is told now."""
        if await reached(router):
            return False
        unreachable([router], when)
        return True

    def commit_failed(router, a, args, verdict, said):
        """Put a commit that ended in an error on record. Where the server says that it
        changed nothing, that is the end of it. Else the router may hold the change: it is
        looked at as after any timer. Not before: a dry run can confirm a timed commit that
        did go in (Junos' commit check does). Returns what to tell the agent."""
        digest, timer = verdict.change_hash, args.get(a.timer)
        untouched = bool(adapters.UNTOUCHED.search(said))
        plan, member_of = session.plans.get(digest), session.sets.get(verdict.change_set)
        reason = getattr(member_of or plan, "reason", "")
        record = st.audit(
            "commit-failed", router=router, hash=digest[:8], owner=session.user, timer=timer,
            state="not-applied" if untouched else "unclear",
            note=" ".join(said.split())[:300], **_in_set(verdict), **origin(verdict),
            **({"reason": reason} if reason else {}))
        if untouched:
            session.notices.append(record)
            return ""
        seconds = a.timer_seconds * int(timer or 0)
        pending = session.pending[router] = st.Pending(
            digest, time.time() + seconds, user=session.user,
            differs="the commit ended in an error",
            args={key: args[key] for key in (a.router, a.config, a.format)
                  if key and key in args},
            diff=plan.diff if plan else None, change_set=verdict.change_set,
            failed="commit", why="its commit ended in an error", request=verdict.request,
            approver=verdict.approver, reason=reason)
        start(watch(router, pending))
        return (f"Holddown: this commit ended in an error that does not say whether the "
                f"change is on {router}. Holddown lets nothing else be committed there "
                f"until it has looked, about {seconds + (policy.grace(router) or 0)} seconds "
                f"from now. Tell the human.")

    def start(look):
        task = asyncio.create_task(look)
        watchers.add(task)
        task.add_done_callback(watchers.discard)

    def left_of(router):
        held = session.pending.get(router)
        return max(0, int(held.deadline - time.time())) if held else 0

    async def check_later(router, pending):
        """Look at a change when its checks are due, also if the agent has gone quiet:
        one that is not in the state it is held to is rolled back now."""
        await asyncio.sleep(max(0, pending.check_by - time.time()))
        try:
            async with acting:
                now = session.pending.get(router)
                if now is None or now.token != pending.token:
                    return                  # confirmed, rolled back, or another commit
                problems = await change_problems(router, now)
                if not problems:
                    return
                why = "; ".join(problems)
                st.audit("checks-failed", router=router, hash=now.change_hash[:8],
                         problems=problems)
                note = await roll_back(router, why)
                if note:
                    not_confirmed(router, f"it was not in the state it is held to ({why})")
                    await lost(router, "when the checks were due")
                session.alerts.append(
                    f"Holddown: the change on {router} was not in the state it is held "
                    f"to when its checks were due ({why}). " + (
                        f"Holddown could not roll it back early ({note}); {router} rolls "
                        f"back by itself in {left_of(router)} seconds." if note else
                        f"Holddown rolled it back on {router} now.")
                    + " Tell the human; do not make the change again before they have "
                      "looked.")
            await tell()
        except Exception as error:      # noqa: BLE001  the router's timer still stands
            st.audit("checks-not-run", router=router, note=f"{type(error).__name__}: {error}")

    def said(lost, unsettled):
        return "; ".join([*(f"{router}: cannot be reached" for router in lost),
                          *(f"{router}: {', '.join(problems)}"
                            for router, problems in unsettled.items())])

    def set_check_by(change_set):
        """When the checks of a committed set are due: its window, from the last commit."""
        times = [held.check_by for held in map(session.pending.get, change_set.routers)
                 if held is not None and held.change_set == change_set.hash]
        return max(times) if times and all(times) else 0

    async def undo_set(change_set, why):
        """Roll back every member of a set that is committed and not confirmed, the last
        one committed first. Returns (routers rolled back, {router: why not})."""
        done, failed, back_to = [], {}, {}
        for member in reversed(change_set.members):
            router = member["router"]
            held = session.pending.get(router)
            if (member["hash"] in change_set.confirmed or held is None
                    or held.change_set != change_set.hash):
                continue
            back_to = origin(held)
            note = await roll_back(router, why, tell=False)
            if note:
                failed[router] = note
                not_confirmed(router, f"the set was not in the state it is held to ({why})")
            else:
                done.append(router)
        session.notices.append(st.audit(
            "change-set-rolled-back", change_set=change_set.id, rolled_back=done,
            failed=failed, why=why, owner=change_set.user, **back_to))
        if not failed:
            session.sets.pop(change_set.hash, None)
        return done, failed

    def undone(change_set, why, done, failed):
        """What to say of a set that was rolled back early."""
        kept = (f" It could not roll back {', '.join(failed)} "
                f"({'; '.join(failed.values())}): what is left rolls back by itself when "
                f"its timer runs out." if failed else "")
        return (f"Change set {change_set.id} was not in the state it is held to when its "
                f"checks were due ({why}). Holddown rolled it back now on "
                f"{', '.join(done) or 'no router'}.{kept} Tell the human; do not make the "
                f"set again before they have looked.")

    async def check_set_later(key, by):
        """Look at a committed set when its checks are due, as check_later() does."""
        await asyncio.sleep(max(0, by - time.time()))
        try:
            async with acting:
                change_set = session.sets.get(key)
                if change_set is None:
                    return                  # confirmed, or rolled back
                left = [m for m in change_set.members if m["hash"] not in change_set.confirmed]
                if not left or any(pol._waiting(session, change_set, m) is None for m in left):
                    return
                lost, unsettled = await set_problems(change_set, left)
                if not (lost or unsettled):
                    return
                why = said(lost, unsettled)
                st.audit("checks-failed", change_set=change_set.id, problems=unsettled,
                         unreachable=lost)
                done, failed = await undo_set(change_set, why)
                session.alerts.append("Holddown: " + undone(change_set, why, done, failed))
            await tell()
        except Exception as error:      # noqa: BLE001  the routers' timers still stand
            st.audit("checks-not-run", change_set=key[:8],
                     note=f"{type(error).__name__}: {error}")

    async def set_problems(change_set, left):
        """(members that cannot be reached, {router: why its sessions are not what the set
        is held to}) for the members of a set that are still to be confirmed."""
        # With every change in place, can each router still be reached? A member that a
        # change on another member cut off is found here, and not by a confirm that fails.
        lost = [m["router"] for m in left if not await reached(m["router"])]
        st.audit("change-set-probed", change_set=change_set.id,
                 routers=[m["router"] for m in left], unreachable=lost)
        if lost:
            return lost, {}
        unsettled = {}
        for member in left:
            router = member["router"]
            problems = []
            if watched_on(policy.adapter_for(router)):
                held = session.pending.get(router)
                problems = (await bgp_problems(
                    router, held, [*change_set.down.get(router, ()),
                                   *held.expected.get("bgp", ())])
                            if held is not None else
                            ["its change is no longer waiting to be confirmed"])
            held = session.pending.get(router)
            if held is not None and held.change_set == change_set.hash:
                problems = [*problems, *await baseline_problems(router, held)]
            if problems:
                unsettled[router] = problems
        # The sessions the change is held to: the policy's standing checks, the set's own,
        # and what its change file says, on the routers of the set or on any other.
        for router, (up, down) in pol.held_to(policy, change_set.routers, change_set).items():
            problems = await sessions_held(router, up, down, change_set=change_set.id)
            if problems:
                unsettled[router] = [*unsettled.get(router, ()), *problems]
        for router, (pings, prefixes) in pol.probed(
                policy, change_set.routers, change_set).items():
            problems = await probe_problems(router, pings, prefixes,
                                            change_set=change_set.id)
            if problems:
                unsettled[router] = [*unsettled.get(router, ()), *problems]
        for router, problems in [*(await measure_problems(change_set)).items(),
                                 *(await records.still_used(change_set.clears)).items()]:
            unsettled[router] = [*unsettled.get(router, ()), *problems]
        return [], unsettled

    def refuse(name, rule, reason, routers=(), change_set="", logged=False):
        """Refuse a call of one of Holddown's own tools, on the record."""
        if not logged:
            st.audit("decision", tool=name, routers=list(routers), verdict="deny",
                     rule=rule, reason=reason, hash="", findings=[], command=None,
                     dry_run=False,
                     **({"change_set": change_set[:8]} if change_set else {}))
        raise Refused(f"Holddown refused this call ({rule}). {reason}")

    records = rec.Record(
        policy, session, refuse, shown, igp_now,
        lambda verdict, plan: _approval_gate(verdict, plan, session, policy))

    async def planned_links(name, ends, routers):
        """What the links an agent says its set brings up have as planned, for the write
        after the confirm (holddown/writes.py)."""
        if policy.writes is None:
            refuse(name, "bad-argument",
                   "This policy has no `writes` section, so Holddown sets nothing live in a "
                   "source of truth. Make the set without `brings_up` and tell the human "
                   "that the record is theirs to update.", routers)
        pairs = rec.pairs(ends, routers)
        if pairs is None:
            refuse(name, "bad-argument",
                   f"`brings_up` is a list of 1 to {wr.MOST} link ends, each as "
                   f"router:interface on a router of the set.", routers)
        try:
            return await asyncio.to_thread(policy.writes.planned, pairs)
        except wr.NotPlanned as problem:
            refuse(name, "not-planned",
                   f"There is nothing to bring up: {problem}. Tell the human before you make "
                   f"the set without `brings_up`.", routers)
        except Exception as error:      # noqa: BLE001  it is down, or answers badly
            refuse(name, "source-unavailable",
                   f"Holddown could not read the link in {policy.writes.source} "
                   f"({type(error).__name__}: {error}), so no set was made. Tell the human.",
                   routers)

    async def still_planned(name, change_set):
        """Refuse the commit of a set when what it writes to the source of truth is no
        longer as its approver is shown it. Before the approval is used, and before
        anything is committed."""
        if policy.writes is None:
            refuse(name, "source-unavailable",
                   "This set changes the record, and the policy no longer has a `writes` "
                   "section. Nothing was committed. Tell the human.", change_set.routers,
                   change_set=change_set.hash)
        try:
            moved = await asyncio.to_thread(policy.writes.moved, change_set.after)
        except Exception as error:      # noqa: BLE001
            refuse(name, "source-unavailable",
                   f"Holddown could not read in {policy.writes.source} what this set "
                   f"changes ({type(error).__name__}: {error}), so nothing was committed. Try "
                   f"again in a moment, or tell the human.", change_set.routers,
                   change_set=change_set.hash)
        if change_set.reservation and not records.held(change_set):
            moved = [f"reservation {change_set.reservation} was given back, or another set "
                     f"uses it", *moved]
        if moved:
            session.sets.pop(change_set.hash, None)
            session.requests.pop(change_set.hash, None)
            st.audit("decision", tool=name, routers=change_set.routers,
                     verdict="deny",
                     rule="inventory-changed", reason="; ".join(moved), hash="",
                     findings=[], command=None, dry_run=False, change_set=change_set.id)
            raise inventory_refusal(moved, f"make the set again with {pol.SET_TOOL}",
                                    policy.writes.source)

    async def make_set(name, args):
        """Dry-run every member of a change set and put the set on record. Each dry run
        goes the way of any other: reserved, judged, forwarded, its plan recorded. One
        that fails refuses the set, and nothing was committed."""
        changes, sessions = args.get("changes"), args.get("established") or []
        fields = {name for name in (s.router, s.config, s.format) if name}
        # A set of one router is for a change that has a change file to be held to.
        # So is one that changes a link whose other end is not Holddown's.
        fewest = 1 if any(args.get(one) for one in ALONE) else 2
        why = args.get(pol.REASON)
        if why is not None:
            problem = pol.reason_problem(why)
            if problem:
                refuse(name, "bad-argument", problem)
            why = why.strip()
        claims = args.get(pol.EVIDENCE)
        if claims is not None:
            problem = (pol.evidence_problem(policy, claims) if why else
                       f"`{pol.EVIDENCE}` is what a `{pol.REASON}` rests on: give both.")
            if problem:
                refuse(name, "bad-argument", problem)
        args = dict(args)
        brief, problem = brief_of(args, why)
        if problem:
            refuse(name, "bad-argument", problem)
        expected, ends = args.pop(pol.EXPECTED, None), args.pop("brings_up", None)
        reservation, retires = args.pop("reservation", None), args.pop("retires", None)
        if (not set(args) <= {"changes", "established", "change", pol.REASON, pol.EVIDENCE,
                              "reachable", "prefixes"}
                or not isinstance(changes, list) or len(changes) < fewest
                or not all(isinstance(c, dict) and set(c) <= fields
                           and isinstance(c.get(s.router), str) and c[s.router]
                           and isinstance(c.get(s.config), str) for c in changes)):
            refuse(name, "bad-argument",
                   f"{name} takes `changes`: a list of two or more entries (one will do "
                   f"with `change`), each with "
                   f"{s.router} and {s.config}"
                   + (f", and {s.format} where it is not the default" if s.format else "")
                   + ", and nothing else; and optionally `established`, `reachable`, "
                     "`prefixes`, `change`, "
                   + "".join(f"`{one}`, " for one in WITH_SET[4:])
                   + f"`{pol.REASON}`, `{pol.EVIDENCE}`, `{pol.SUMMARY}`, `{pol.AFFECTED}` "
                     f"and `{pol.EXPECTED}`.")
        routers = [change[s.router] for change in changes]
        request = None
        if policy.changes_required and not args.get("change"):
            refuse(name, "change-required",
                   "This policy takes a change set only for a change request a person "
                   "has put on file: give its name as `change`. Ask the human for it.",
                   routers)
        if (policy.reason_required and not args.get("change") and not why):
            refuse(name, "reason-required",
                   f"This policy wants to know why a change is "
                   f"made. If a person asked for it through a change request, give its "
                   f"name as `change`. If you decided on it yourself, give `{pol.REASON}`: "
                   f"what you saw and what the change is meant to do.", routers)
        wanted = policy.evidence_required and why and not claims and not args.get("change")
        if wanted:
            refuse(name, "evidence-required",
                   f"This policy takes a reason only with `{pol.EVIDENCE}`: show commands "
                   f"you have run, and the text in their output that the reason rests "
                   f"on. Holddown reads them itself.", routers)
        wanted = (policy.summary_required and why and not args.get("change")
                  and not (brief.get("summary") and brief.get("affected")))
        if wanted:
            refuse(name, "summary-required",
                   f"This policy takes a reason only with `{pol.SUMMARY}` (what the change "
                   f"does) and `{pol.AFFECTED}` (the devices, sessions and services it "
                   f"could affect), for the human who approves it.", routers)
        if args.get("change"):
            request, problem = pol.read_change(policy, args["change"])
            if problem:
                refuse(name, "no-such-change", problem, routers)
            outside = [router for router in routers if router not in request["routers"]]
            if request["routers"] and outside:
                refuse(name, "outside-the-change",
                       f"Change request {request['name']} is for "
                       f"{', '.join(request['routers'])}, and not for "
                       f"{', '.join(outside)}. Do not retry it with other routers; tell "
                       f"the human.", routers)
        if len(set(routers)) != len(routers):
            refuse(name, "bad-argument",
                   "A router is in a change set once: put all of its changes in one entry.",
                   routers)
        kinds = {router: policy.adapter_for(router) for router in routers}
        strangers = [router for router, a in kinds.items() if a is None]
        if strangers:
            verdict = pol._unknown(policy, strangers)
            refuse(name, verdict.rule, verdict.reason, routers)
        if expected is not None:
            if (not isinstance(expected, dict) or not expected
                    or not set(expected) <= set(routers)):
                refuse(name, "bad-argument",
                       f"`{pol.EXPECTED}` of a set is an object by router of the set, each "
                       f"with what its change is meant to take down.", routers)
            for router, its in expected.items():
                problem = pol.expected_problem(its)
                if problem:
                    refuse(name, "bad-argument", f"For {router}: {problem}", routers)
                problem = expected_refusal(router, pol.expected_of(its))
                if problem:
                    refuse(name, *problem, routers)
            expected = {router: pol.expected_of(its) for router, its in expected.items()}
        established = {}
        for entry in sessions if isinstance(sessions, list) else [None]:
            a = kinds.get(entry.get(s.router)) if isinstance(entry, dict) else None
            peer = entry.get("neighbor") if isinstance(entry, dict) else None
            if (a is None or set(entry) != {s.router, "neighbor"} or not isinstance(peer, str)
                    or not adapters.is_peer(peer)):
                refuse(name, "bad-argument",
                       f"`established` is a list of entries with {s.router}, a router of "
                       f"the set, and `neighbor`, the address of a BGP neighbour (address@VRF "
                       f"in a VRF).", routers)
            if not (a.bgp_command and a.bgp_states):
                refuse(name, "bad-argument",
                       f"Holddown cannot read the BGP sessions of {entry[s.router]}, so it "
                       f"cannot hold the set to one.", routers)
            established.setdefault(entry[s.router], [])
            if peer not in established[entry[s.router]]:
                established[entry[s.router]].append(peer)
        for router, peers in (request["established"] if request else {}).items():
            established[router] = list(dict.fromkeys([*established.get(router, ()), *peers]))
        tried = {}
        for kind in pol.PROBES:
            try:
                tried[kind] = pol.probes(args.get(kind), f"`{kind}`", kind)
            except ValueError as error:
                refuse(name, "bad-argument", f"{error}.", routers)
            outside = [router for router in tried[kind] if router not in routers]
            if outside:
                refuse(name, "bad-argument",
                       f"`{kind}` is by router of the set, and {', '.join(outside)} "
                       f"is not one.", routers)
        problem = pol.probes_problem(policy.adapter_for, tried["reachable"],
                                     tried["prefixes"])
        if problem:
            refuse(name, "bad-argument", f"{problem}.", routers)
        for kind in pol.PROBES:
            for router, entries in (request[kind] if request else {}).items():
                tried[kind][router] = pol.merged(tried[kind].get(router, ()), entries)
        goes_live = await planned_links(name, ends, routers) if ends is not None else []
        in_record = await records.for_set(name, reservation, retires, routers)
        proof = await read_evidence(name, claims, routers) if claims else []
        members, content, started = [], [], time.time()
        for change in changes:
            router, a = change[s.router], kinds[change[s.router]]
            try:
                reply = await forward(
                    policy.commit, {**change, a.dry_run: True,
                                    **({pol.REASON: why} if why and reason_is_ours(
                                        schemas.get(policy.commit)) else {})}, alone=False)
            except Refused as refusal:
                refuse(name, "change-set-dry-run-failed",
                       f"The dry run on {router} was refused or failed, so no set was made "
                       f"and nothing was committed. {refusal}", routers)
            reply = reply[0] if isinstance(reply, tuple) else reply
            digest = pol.change_hash(a, router, change)
            plan = session.plans.get(digest)
            if plan is None or plan.created_at < started:
                refuse(name, "change-set-dry-run-failed",
                       f"The dry run on {router} did not show a change, so no set was "
                       f"made and nothing was committed. {router} answered: "
                       f"{_text(types.CallToolResult(content=reply))[:500]}", routers)
            members.append({"router": router, "hash": digest, "args": dict(change),
                            "diff": plan.diff, "state": plan.state, "mgmt": plan.mgmt,
                            "findings": list(plan.findings), "config_text": plan.config_text})
            content += [types.TextContent(type="text", text=f"== {len(members)}. {router} =="),
                        *reply]
        about = ({"change": request["name"], "down": request["down"],
                  "timer": request["timer"], "check": request["check"]} if request else {})
        if expected:
            about["expected"] = expected
        if goes_live:
            about["brings_up"] = goes_live
        about.update(in_record)
        if "reservation" in about:
            about["notes"] = [*about.get("notes", ()), *records.compared(
                about, [(m["router"], m["diff"]) for m in members])]
        about.update({kind: listed for kind, listed in tried.items() if listed})
        about.update({kind: request[kind] for kind in pol.MEASURES
                      if request and request[kind]})
        if why:
            about.update(reason=why, evidence=proof, **brief)
            if policy.reason_validator:
                diffs = "\n\n".join(f"== {i}. {m['router']} ==\n{m['diff']}"
                                    for i, m in enumerate(members, 1))
                try:
                    about["note"] = await validated(
                        name, routers,
                        tuple(dict.fromkeys(f for m in members for f in m["findings"])),
                        diffs, why, proof, brief)
                except Refused:
                    # The members' dry runs are not left behind to be committed one by one.
                    for member in members:
                        session.plans.pop(member["hash"], None)
                    raise
        change_set = st.ChangeSet(
            st.set_hash([m["hash"] for m in members], established, **about), members,
            session.user, established=established, **about)
        change_set.impact = pol.set_impact(policy, change_set)
        # A change on a router is a member of one open set: an older set of this agent
        # that names one of these routers is dropped.
        for key in list(session.sets):
            older = session.sets.get(key)
            if older is not None and set(older.routers) & set(routers):
                del session.sets[key]
        session.sets[change_set.hash] = change_set
        if change_set.reservation:
            records.bound(change_set)
        st.audit("decision", tool=name, routers=routers, verdict="allow",
                 rule="change-set", reason="", hash="", findings=list(change_set.findings),
                 command=None, dry_run=True, change_set=change_set.id)
        st.audit("change-set-recorded", change_set=change_set.id, routers=routers,
                 members=[m["hash"][:8] for m in members],
                 findings=list(change_set.findings), established=established, **about)
        content.append(types.TextContent(type="text",
                                         text=pol.set_forecast(policy, change_set)))
        return content

    async def from_template(name, args):
        """The upstream's template tool. The upstream renders the template and applies
        nothing; what it rendered is then a change like any other: dry-run on one router
        through the commit tool, or made into a change set of one member per router. So a
        template has no way to a router that a change written by hand does not have."""
        t = s.template
        routers = [args[s.router]] if args.get(s.router) else []
        listed = args.get(s.routers) if s.routers else None
        extras = {key: args[key] for key in (*WITH_TEMPLATE, *WITH_SET) if key in args}
        known = {t.content, t.variables, t.apply, s.router, s.routers, s.format,
                 *t.ignored, *extras}
        if (set(args) - known
                or not all(isinstance(args.get(key), str) and args[key].strip()
                           for key in (t.content, t.variables))
                or not isinstance(args.get(s.router, ""), str)
                or not (listed is None or isinstance(listed, list)
                        and all(isinstance(r, str) and r for r in listed))
                or not isinstance(args.get(s.format, ""), str)):
            refuse(name, "bad-argument",
                   f"{name} takes {t.content} and {t.variables}, the routers in "
                   f"{s.router}" + (f" or {s.routers}" if s.routers else "")
                   + (f", {s.format} where the format is not to be worked out" if s.format
                      else "")
                   + f", and optionally {', '.join((*WITH_SET, *WITH_TEMPLATE))}.", routers)
        routers += [r for r in listed or () if r not in routers]
        said = args.get(s.format) if s.format else None
        try:
            result = await upstream.call_tool(name, {
                t.content: args[t.content], t.variables: args[t.variables],
                **({s.format: said} if said else {})})
        except Exception as error:      # the upstream's own validation of the arguments
            refuse(name, "template-not-rendered",
                   f"The server did not render the template, and nothing was dry-run or "
                   f"committed: {error}", routers)
        text = _text(result)
        config = None if result.isError else t.rendered(text)
        if not config or not config.strip():
            refuse(name, "template-not-rendered",
                   f"The server did not render the template, and nothing was dry-run or "
                   f"committed. It answered: {text[:500]}", routers)
        kind = said or (t.format_of(config) if t.format_of and s.format else None)
        change = {s.config: config, **({s.format: kind} if kind else {})}
        st.audit("template-rendered", tool=name, routers=routers, format=kind or "",
                 lines=len(config.splitlines()))
        shown = ("Holddown: the template rendered to this configuration"
                 + (f" (format {kind})" if kind else "") + f":\n\n{config}\n\n")
        if not routers:
            if extras:
                refuse(name, "bad-argument",
                       f"{', '.join(extras)} go with a change, and no router was named.")
            return [types.TextContent(type="text", text=shown + (
                f"No router was named, so nothing was dry-run. Call {name} again with the "
                f"routers, or dry-run this configuration with {policy.commit}."))]
        as_set = len(routers) > 1 or bool(ALONE & set(extras))
        if not as_set and set(extras) & set(WITH_SET):
            refuse(name, "bad-argument",
                   f"{', '.join(sorted(set(extras) & set(WITH_SET)))} are for a change set: "
                   f"two or more routers, or one with `change`.", routers)
        if as_set:
            reply = await make_set(pol.SET_TOOL, {
                "changes": [{s.router: router, **change} for router in routers], **extras})
            note = ("This tool commits nothing through Holddown. The configuration is "
                    "now a change set of one member per router, dry-run on each:")
        else:
            reply = await forward(policy.commit, {s.router: routers[0], **change,
                                                  a_dry_run(routers[0]): True, **extras})
            reply = reply[0] if isinstance(reply, tuple) else reply
            given = ", ".join(f"{key} {value!r}" if key != s.config else
                              f"{key} the configuration above, to the letter"
                              for key, value in {s.router: routers[0], **change}.items())
            note = (f"This tool commits nothing through Holddown. The configuration was "
                    f"dry-run on {routers[0]} as a change of {policy.commit}; to commit it, "
                    f"call {policy.commit} with {given}. Its dry run:")
        return [types.TextContent(type="text", text=shown + note), *reply]

    def a_dry_run(router):
        return policy.adapter_for(router).dry_run

    async def commit_set(name, args):
        """Commit every member of a change set, in its order, or all at once where the
        policy's `changes: set_commit` is `together`. Every router of the set is
        held first, so that the set is judged against what is on the routers and nothing
        else is committed in between. Each member is committed as any change is, with the
        timer the set was sized for. In order, the first member that fails stops the rest;
        all at once, one that fails stops the set. What was committed is then not
        confirmed and rolls back by itself."""
        change_set = pol.find_set(session, args.get("change_set"))
        routers = change_set.routers if change_set else []
        async with contextlib.AsyncExitStack() as held:
            for router in sorted(routers):      # one order for every proxy: no deadlock
                try:
                    await held.enter_async_context(st.reserved(session.pending, router))
                except st.Busy:
                    refuse(name, "router-busy",
                           f"Another commit or dry run is being made on {router} right "
                           f"now. Nothing of the set was committed. Try again in a moment.",
                           routers, change_set=change_set.hash)
            if change_set and change_set.after and not change_set.committed:
                await still_planned(name, change_set)
            if (policy.inventory and change_set and not change_set.committed):
                moved = pol.inventory_moved(
                    policy, change_set.impact, pol.set_impact(policy, change_set),
                    [(m["router"], m.get("mgmt"))
                     for m in change_set.members])
                if moved:
                    session.sets.pop(change_set.hash, None)
                    session.requests.pop(change_set.hash, None)
                    st.audit("decision", tool=name, routers=routers, verdict="deny",
                             rule="inventory-changed",
                             reason="; ".join(moved), hash="", findings=[], command=None,
                             dry_run=False, change_set=change_set.id)
                    raise inventory_refusal(moved, f"make the set again with {pol.SET_TOOL}")
            verdict = pol.decide(policy, session, name, args)
            if verdict.decision != "deny":
                verdict = clock_checked(verdict)
            if verdict.decision != "deny" and not set(args) <= {"change_set", "timer_seconds"}:
                verdict = pol.Verdict("deny", "bad-argument",
                                      f"{name} takes `change_set` and `timer_seconds`.",
                                      change_set=verdict.change_set)
            seconds, timers = 0, {}
            if verdict.decision != "deny":
                seconds, timers, _, _ = pol.set_timers(policy, change_set,
                                                       args.get("timer_seconds"))
            if verdict.decision == "ask":
                verdict = _set_gate(verdict, session, policy, seconds)
            st.audit("decision", tool=name, routers=routers, verdict=verdict.decision,
                     rule=verdict.rule, reason=verdict.reason,
                     hash=verdict.change_hash[:8], findings=list(verdict.findings),
                     command=None, dry_run=False, **_in_set(verdict))
            if verdict.decision != "allow":
                raise Refused(f"Holddown refused this call ({verdict.rule}). {verdict.reason}")
            # What the approver was shown is compared for every member before the first
            # commit: after it, a member's commit may take down what the next one sees.
            changed = []
            for member in change_set.members:
                changed += [f"{member['router']}: {text}" for text in await state_problems(
                    member["router"], member.get("state"), member["hash"],
                    change_set=change_set.id)]
            if changed:
                session.sets.pop(change_set.hash, None)
                st.audit("decision", tool=name, routers=routers, verdict="deny",
                         rule="state-changed", reason="; ".join(changed),
                         hash="", findings=[], command=None, dry_run=False,
                         change_set=change_set.id)
                raise state_refusal(changed, f"make the set again with {pol.SET_TOOL}")
            moved = []
            for member in change_set.members:
                problem = await diff_problem(
                    member["router"], member["args"], member["diff"],
                    member["hash"],
                    change_set=change_set.id)
                if problem:
                    moved.append(f"{member['router']}: {problem}")
            if moved:
                session.sets.pop(change_set.hash, None)
                st.audit("decision", tool=name, routers=routers, verdict="deny",
                         rule="config-changed", reason="; ".join(moved),
                         hash="", findings=[], command=None, dry_run=False,
                         change_set=change_set.id)
                raise diff_refusal(moved, f"Make the set again with {pol.SET_TOOL}")
            # Every member is read before the first commit: a change on one router can
            # take down what another router of the set has up.
            try:
                for member in change_set.members:
                    if baseline_kinds(member["router"]):
                        snapshots[member["router"]] = await snapshot_before(
                            member["router"], member["hash"])
                if change_set.interface_errors:
                    change_set.counted = await counted_before(change_set)
                    session.sets[change_set.hash] = change_set
            except Refused as refusal:
                for member in change_set.members:
                    snapshots.pop(member["router"], None)
                st.audit("decision", tool=name, routers=routers, verdict="deny",
                         rule="baseline-unread", reason=str(refusal),
                         hash="", findings=[], command=None, dry_run=False,
                         change_set=change_set.id)
                raise
            if change_set.after:
                records.booked(change_set, verdict)
            started = time.time()

            async def commit_member(member):
                """(what the router answered, why the set stops here or "")."""
                router = member["router"]
                a = policy.adapter_for(router)
                late = time.time() - started > len(routers) * pol.SET_COMMIT_SECONDS
                if late:
                    return [], ("the commits before it took longer than the set's timers "
                                "allow for")
                one = pol.Verdict(
                    "allow", verdict.rule, change_hash=member["hash"],
                    findings=tuple(member["findings"]),
                    request=verdict.request, approver=verdict.approver,
                    change_set=change_set.hash)
                try:
                    reply = await sent(policy.commit,
                                       {**member["args"], a.timer: timers[router]}, one, a)
                    reply = reply[0] if isinstance(reply, tuple) else reply
                except Exception as error:      # noqa: BLE001  refused, or the upstream is gone
                    reply = [types.TextContent(type="text", text=str(error))]
                reply = [types.TextContent(type="text", text=f"== {router} =="), *reply]
                now = session.pending.get(router)
                if (now is None or now.change_hash != member["hash"]
                        or now.change_set != change_set.hash):
                    return reply, "the commit failed"
                if now.failed:
                    return reply, "the commit failed, and the change may be on it"
                if now.differs:
                    return reply, (f"what it changed is not what its dry run showed "
                                   f"({now.differs})")
                return reply, ""

            if policy.set_commit == "together":
                # Every router is reached out of band: no member can cut the path to
                # another, so none has to wait for the one before it.
                results = await asyncio.gather(*map(commit_member, change_set.members))
            else:
                results = []
                for member in change_set.members:
                    results.append(await commit_member(member))
                    if results[-1][1]:
                        break
            content = [item for reply, _ in results for item in reply]
            # In order, the results stop at the first member that failed.
            done = [member["router"] for member, (_, problem) in
                    zip(change_set.members, results, strict=False) if not problem]
            failed = [(member["router"], problem) for member, (_, problem) in
                      zip(change_set.members, results, strict=False) if problem]
            if failed:
                router, problem = failed[0]
                change_set = session.sets.get(change_set.hash, change_set)
                if not change_set.committed:    # a set serves one commit, begun or not
                    change_set.committed.append("")
                    session.sets[change_set.hash] = change_set
                for member in change_set.members:
                    now = session.pending.get(member["router"])
                    if (now is not None and now.change_set == change_set.hash
                            and now.failed != "commit"):
                        not_confirmed(member["router"], f"the set's commit failed on {router}",
                                      told=True)
                session.notices.append(st.audit(
                    "change-set-stopped", change_set=change_set.id, router=router,
                    note=problem, committed=done, **origin(verdict),
                    **({"reason": change_set.reason} if change_set.reason else {})))
                where = ("failed on " + ", ".join(f"{r} ({p})" for r, p in failed)
                         if policy.set_commit == "together" else
                         f"stopped at {router}: {problem}")
                committed = "Committed" if policy.set_commit == "together" else \
                    "Committed before it"
                raise Refused(
                    f"Holddown: the commit of change set {change_set.id} {where}. "
                    f"{committed}: {', '.join(done) or 'nothing'}. Holddown will confirm "
                    f"nothing of this set, and what was committed rolls back by itself "
                    f"within {seconds} seconds. Tell the human; do not make the set again "
                    f"before the routers have rolled back.\n\n"
                    + "\n".join(item.text for item in content if getattr(item, "text", "")))
            st.audit("change-set-committed", change_set=change_set.id, routers=routers,
                     timer_seconds=seconds, request=verdict.request,
                     approver=verdict.approver)
            by, soon = set_check_by(change_set), ""
            if by:
                start(check_set_later(change_set.hash, by))
                soon = (f" Holddown looks at the set itself in {int(by - time.time())} "
                        f"seconds, and rolls it back at once if it is not in the state "
                        f"it is held to by then.")
            content.append(types.TextContent(type="text", text=(
                f"Holddown: change set {change_set.id} is committed on every router: "
                f"{', '.join(routers)}. Each rolls back by itself in {seconds} seconds "
                f"unless the set is confirmed.{soon} Next: check every router with a show "
                f"command, then call {pol.SET_CONFIRM} with change_set={change_set.id}.")))
            return content

    async def reached(router):
        """Whether a router answers a command now, asked a few times: after a change on
        its neighbour a router can be out of reach for some seconds."""
        a = policy.adapter_for(router)
        for attempt in range(PROBES):
            if attempt:
                await asyncio.sleep(PROBE_AGAIN)
            try:
                reply = await upstream.call_tool(
                    policy.raw["tools"]["command"][0],
                    {a.router: router, a.command: a.bgp_command or a.example_check})
            except Exception:           # noqa: BLE001  the upstream is gone or answers badly
                continue
            if not reply.isError and not _text(reply).lstrip().startswith(a.failure_prefixes):
                return True
        return False

    async def confirm_set(name, args):
        async with acting:
            return await confirm_set_now(name, args)

    async def confirm_set_now(name, args):
        """Confirm every member of a change set, or none. The rules, and then the proxy's
        own look at the BGP sessions, are passed by all the members before the first
        confirm is sent. After that the confirms go out one by one: a router that cannot
        be reached then leaves the set split, which is said and put on record."""
        verdict = pol.decide(policy, session, name, args)
        change_set = session.sets.get(verdict.change_set) if verdict.change_set else None
        routers = change_set.routers if change_set else []
        if verdict.decision != "allow" or set(args) != {"change_set"}:
            refuse(name, *((verdict.rule, verdict.reason) if verdict.decision != "allow" else
                           ("bad-argument", f"{name} takes `change_set` and nothing else.")),
                   routers, verdict.change_set)
        left = [m for m in change_set.members if m["hash"] not in change_set.confirmed]
        away, unsettled = await set_problems(change_set, left)
        by = set_check_by(change_set)
        if (away or unsettled) and by and time.time() >= by:
            why = said(away, unsettled)
            st.audit("checks-failed", change_set=change_set.id, problems=unsettled,
                     unreachable=away)
            done, failed = await undo_set(change_set, why)
            refuse(name, "checks-failed", undone(change_set, why, done, failed), routers,
                   change_set.hash)
        soon = (f" The checks are due in {int(by - time.time())} seconds: if the set is "
                f"not in that state by then, Holddown rolls it back at once." if by else "")
        if away:
            unreachable(away, "before the confirm")
            refuse(name, "member-unreachable",
                   f"Holddown cannot reach {', '.join(away)} with change set "
                   f"{change_set.id} in place, so no member was confirmed. Every member "
                   f"rolls back by itself when its timer runs out. If the router should "
                   f"be reachable, call {name} again; if not, let the set roll back, and "
                   f"tell the human.{soon}", routers, change_set.hash)
        if unsettled:
            for router, problems in unsettled.items():
                not_confirmed(router, f"it was not in the state the set is held to "
                                      f"({', '.join(problems)})")
            what = "; ".join(f"{router}: {', '.join(problems)}"
                             for router, problems in unsettled.items())
            refuse(name, "state-not-reached",
                   f"The routers are not in the state change set {change_set.id} is held "
                   f"to ({what}). No member was confirmed. A session can take a minute "
                   f"to come up: look again and call {name} again. Every member rolls back "
                   f"by itself when its timer runs out; if the sessions do not get there, "
                   f"let them, and tell the human.{soon}", routers, change_set.hash)
        st.audit("decision", tool=name, routers=routers, verdict="allow",
                 rule=verdict.rule, reason="", hash="", findings=list(verdict.findings),
                 command=None, dry_run=False, change_set=change_set.id)
        failed, content = {}, []
        for member in left:
            router = member["router"]
            a = policy.adapter_for(router)
            try:
                result = await upstream.call_tool(policy.confirm, {a.router: router})
                text = _text(result)
                done = not result.isError and text.startswith(a.confirm_ok)
            except Exception as error:      # noqa: BLE001  the upstream is gone or answers badly
                text, done = f"{type(error).__name__}: {error}", False
            content.append(types.TextContent(type="text", text=f"{router}: {text}"))
            if not done:
                failed[router] = text
                continue
            held = session.pending.pop(router, None)
            change_set.confirmed.append(member["hash"])
            session.sets[change_set.hash] = change_set
            st.audit("confirmed", router=router, hash=member["hash"][:8],
                     change_set=change_set.id, **(origin(held) if held else {}))
        if not failed:
            del session.sets[change_set.hash]
            st.audit("change-set-confirmed", change_set=change_set.id, routers=routers)
            content.append(types.TextContent(
                type="text", text=f"Holddown: change set {change_set.id} is confirmed on "
                                  f"every router: {', '.join(routers)}."))
            if change_set.after:
                # A task of its own: an agent that goes away now does not stop it.
                writing = asyncio.create_task(records.confirmed(change_set))
                watchers.add(writing)
                writing.add_done_callback(watchers.discard)
                content += [types.TextContent(type="text", text=f"Holddown: {line}")
                            for line in await asyncio.shield(writing)]
            return content
        kept = [m["router"] for m in change_set.members if m["hash"] in change_set.confirmed]
        back_to = {}
        for router in failed:
            held = not_confirmed(router, "its confirm ended in an error", failed="confirm",
                                 told=True)
            back_to = origin(held) if held else back_to
        session.notices.append(st.audit(
            "change-set-split", change_set=change_set.id, router=", ".join(failed),
            confirmed=kept, failed=failed, **back_to))
        raise Refused(
            f"Holddown: change set {change_set.id} is SPLIT. Confirmed, and staying: "
            f"{', '.join(kept) or 'none'}. Not confirmed: {', '.join(failed)}, which roll "
            f"back by themselves when their timers run out unless a new call of {name} "
            f"confirms them in time. Call it again now, once; if it fails again, tell the "
            f"human at once: the routers no longer hold one consistent change.\n\n"
            + "\n".join(item.text for item in content))

    async def sent(name, args, verdict, a, alone=True, why="", proof=(), brief=None):
        """Forward a call that was allowed, and keep the record of what it did. `a` is
        the adapter of the router a commit or a confirm is for, and the server for any
        other call. `alone` is False for the dry run of a member of a change set, whose
        next steps are the set's and not the one change's."""
        if name == policy.commit and a.comment and not args.get(a.dry_run):
            tag = pol.commit_tag(verdict.change_hash, session.user, verdict.request,
                                 verdict.approver)
            args = {**args, a.comment: f"{args.get(a.comment) or ''} {tag}".strip()}
        router = args.get(a.router, "")
        watched = (name in (policy.commit, policy.confirm)
                   and watched_on(a))
        before = None
        seen = {}
        if (name == policy.commit and not args.get(a.dry_run) and not verdict.change_set
                and (plan := session.plans.get(verdict.change_hash)) is not None):
            changed = await state_problems(router, plan.state, verdict.change_hash)
            if changed:
                session.plans.pop(verdict.change_hash, None)
                st.audit("decision", tool=name, routers=[router], verdict="deny",
                         rule="state-changed", reason="; ".join(changed),
                         hash=verdict.change_hash[:8], findings=list(verdict.findings),
                         command=None, dry_run=False)
                raise state_refusal(changed, "dry-run the change again")
            moved = await diff_problem(router, args, plan.diff,
                                       verdict.change_hash)
            if moved:
                session.plans.pop(verdict.change_hash, None)
                session.requests.pop(verdict.change_hash, None)
                st.audit("decision", tool=name, routers=[router], verdict="deny",
                         rule="config-changed", reason=moved,
                         hash=verdict.change_hash[:8], findings=list(verdict.findings),
                         command=None, dry_run=False)
                raise diff_refusal([moved], "Dry-run the change again")
        if name == policy.commit and not args.get(a.dry_run):
            seen = snapshots.pop(router, None)
            if seen is None and baseline_kinds(router):
                try:
                    seen = await snapshot_before(router, verdict.change_hash)
                except Refused as refusal:
                    st.audit("decision", tool=name, routers=[router], verdict="deny",
                             rule="baseline-unread", reason=str(refusal),
                             hash=verdict.change_hash[:8], findings=list(verdict.findings),
                             command=None, dry_run=False, **_in_set(verdict))
                    raise
        if watched and name == policy.commit and not args.get(a.dry_run):
            before = await bgp_sessions(router)     # to see afterwards what the change cost
        if name == policy.confirm:
            held = session.pending.get(router)
            problems = await change_problems(router, held)
            due = held.check_by if held else 0
            if problems and due and time.time() >= due:
                why = "; ".join(problems)
                st.audit("checks-failed", router=router, hash=held.change_hash[:8],
                         problems=problems)
                note = await roll_back(router, why)
                if note:
                    not_confirmed(router, f"it was not in the state it is held to ({why})")
                    await lost(router, "at the confirm")
                raise Refused(
                    f"Holddown refused this call (checks-failed). The change on {router} "
                    f"was not in the state it is held to when its checks were due ({why}). "
                    + (f"Holddown could not roll it back early ({note}); {router} rolls "
                       f"back by itself in {left_of(router)} seconds." if note else
                       f"Holddown rolled it back on {router} now.")
                    + " Tell the human; do not make the change again before they have "
                      "looked.")
            if problems:
                not_confirmed(router, f"it was not in the state it is held to "
                                      f"({'; '.join(problems)})")
                away = held is not None and await lost(router, "at the confirm")
                left = left_of(router)
                if away:
                    raise Refused(
                        f"Holddown refused this call (router-unreachable). Holddown cannot "
                        f"reach {router}, so the change is not confirmed. {router} rolls it "
                        f"back by itself in {left} seconds. If it should be reachable, call "
                        f"{policy.confirm} again before that. Tell the human now.")
                soon = (f" The checks are due in {int(due - time.time())} seconds: after "
                        f"that Holddown rolls the change back at once." if due else "")
                raise Refused(
                    f"Holddown refused this call (state-not-reached). {router} is not in "
                    f"the state this change is held to: "
                    f"{'; '.join(problems)}. A session can take a minute to come up: look "
                    f"again and call {policy.confirm} again. {router} rolls back by itself "
                    f"in {left} seconds if the change is not confirmed by then; if the "
                    f"sessions do not get there, let it, and tell the human.{soon}")
        asked = {}
        if policy.redact.on and s.filters and name in policy.command:
            # The upstream is asked for the whole output, and the filters are applied
            # here to the redacted text: a pattern is never tried on a secret.
            args, asked = filters.taken(args)
            try:
                filters.shape("", **asked)
            except ValueError as error:
                st.audit("decision", tool=name, routers=pol.routers_of(s, args),
                         verdict="deny", rule="bad-argument",
                         reason=str(error), hash="", findings=[],
                         command=args.get(s.command), dry_run=False)
                raise Refused(f"Holddown refused this call (bad-argument). {error}.") from None
        real = name == policy.commit and not args.get(a.dry_run)
        try:
            result = await upstream.call_tool(name, args)
        except BaseException as error:  # also a cancelled call: the agent went away
            said, note = f"{type(error).__name__}: {error}", ""
            if real:
                note = commit_failed(router, a, args, verdict, said)
            elif name == policy.confirm and not_confirmed(
                    router, "its confirm ended in an error", failed="confirm"):
                st.audit("confirm-failed", router=router, note=said[:300])
            if (isinstance(error, Exception) and (real or name == policy.confirm)
                    and not verdict.change_set and session.pending.get(router)):
                await lost(router, f"after the {'commit' if real else 'confirm'}")
            if note and isinstance(error, Exception):
                raise Refused(f"{said}\n\n{note}") from error
            raise
        text = _text(result)
        content = list(result.content)
        failed = bool(result.isError) or text.lstrip().startswith(a.failure_prefixes)
        structured = result.structuredContent
        if asked and not result.isError:
            def cut(words):
                return filters.shaped(policy.redact.text(words), asked, s.failure_prefixes,
                                      batch=bool(s.routers and s.routers in args))
            content = [block.model_copy(update={"text": cut(block.text)})
                       if isinstance(block, types.TextContent) else block
                       for block in content]
            if isinstance(structured, dict) and isinstance(structured.get("result"), str):
                structured = {**structured, "result": cut(structured["result"])}

        if name == policy.commit:
            router, digest = args.get(a.router, ""), verdict.change_hash
            if args.get(a.dry_run) and text.startswith(a.dry_run_ok):
                diff = a.diff_of(text)
                now = {router: await state_now(router, diff)}
                st.audit("state-read", router=router, hash=digest[:8],
                         kinds={kind: None if states is None else len(states)
                                for kind, states in now[router].items()})
                plan = st.Plan(router, diff, await findings_now(router, a, diff),
                               args.get(a.config, ""), reason=why, evidence=list(proof),
                               impact=impact_of(policy, [(router, diff)], now), state=now,
                               mgmt=list(policy.mgmt(router) or ()),
                               **(brief or {}))
                if (why and alone and policy.reason_validator):
                    plan.note = await validated(name, [router],
                                                plan.findings, diff, why, plan.evidence,
                                                brief)
                older = session.plans.get(digest)
                if older is not None and (
                        older.reason, st.claims(older.evidence), older.summary,
                        older.affected, older.expected, older.impact) != (
                            why, st.claims(plan.evidence), plan.summary, plan.affected,
                            plan.expected, plan.impact):
                    # An approver of the earlier dry run was shown another reason.
                    session.requests.pop(digest, None)
                session.plans[digest] = plan
                st.audit("plan-recorded", router=router, hash=digest[:8],
                         findings=list(plan.findings), **({"reason": why} if why else {}))
                # The findings are known now, so say now what the commit will meet.
                if alone:
                    # Dry-run by itself, the change is one change again: an open set of
                    # this agent that names the router, and is not committed, is dropped.
                    for key in list(session.sets):
                        older = session.sets.get(key)
                        if older and router in older.routers and not older.committed:
                            del session.sets[key]
                            st.audit("change-set-dropped", change_set=older.id,
                                     router=router, note="dry-run by itself")
                    content.append(types.TextContent(
                        type="text", text=pol.forecast(policy, router, plan.findings,
                                                        plan.expected, plan.impact,
                                                        plan.affected)))
            elif not args.get(a.dry_run) and text.startswith(a.commit_ok):
                plan, differs = session.plans.pop(digest, None), ""
                if plan is not None:
                    session.used.add(digest)
                    differs = pol.commit_differs(a, plan, a.committed_diff(text),
                                                 policy.mgmt(router))
                    differs = "; ".join(filter(None, (
                        differs, await witnessed(router, a, plan, digest))))
                timer = args.get(a.timer)
                if timer:
                    again = {key: args[key] for key in (a.router, a.config, a.format)
                             if key and key in args}
                    expect, wide = (a.bgp_expect(plan.diff) if watched and plan
                                    else ({}, False))
                    expect = held_expect(router, a, expect)
                    member_of = session.sets.get(verdict.change_set)
                    window = (member_of.check if member_of else 0) or policy.check_seconds
                    seconds = a.timer_seconds * int(timer)
                    pending = session.pending[router] = st.Pending(
                        digest, time.time() + seconds, differs=differs,
                        args=again, diff=plan.diff if plan else None,
                        bgp_before=before, expect=expect, wide=wide, user=session.user,
                        before=seen or {},
                        expected=(member_of.expected.get(router, {}) if member_of
                                  else plan.expected if plan else {}),
                        told=bool(differs),     # the notice of it says that it rolls back
                        request=verdict.request, approver=verdict.approver,
                        reason=getattr(member_of or plan, "reason", "") or why,
                        change_set=verdict.change_set,
                        check_by=time.time() + window if 0 < window < seconds else 0)
                    looks = [watch(router, pending)]
                    if pending.check_by and member_of is None:      # a set has its own
                        looks.append(check_later(router, pending))
                        content.append(types.TextContent(type="text", text=(
                            f"Holddown looks at {router} itself in {window} seconds, and "
                            f"rolls the change back at once if it is not in the state it "
                            f"is held to by then.")))
                    for look in looks:
                        start(look)
                change_set = session.sets.get(verdict.change_set)
                if change_set is not None:
                    change_set.committed.append(digest)
                    session.sets[change_set.hash] = change_set
                said = (plan.reason if plan else "") or why
                st.audit("committed", router=router, hash=digest[:8], request=verdict.request,
                         approver=verdict.approver,
                         **{a.timer: timer}, **_in_set(verdict),
                         **({} if timer else {"permanent": True}),
                         **({"reason": said} if said else {}),
                         **logged_diff(a.committed_diff(text), plan.diff if plan else None))
                if differs:
                    # The rules and the approver judged the dry run's diff. This is not it.
                    session.notices.append(st.audit(
                        "commit-differs", router=router, hash=digest[:8], note=differs,
                        timer=timer, **origin(verdict),
                        **({"reason": said} if said else {}),
                        planned=policy.redact.text(plan.diff),
                        committed=policy.redact.text(a.committed_diff(text))))
                    after = (f"Holddown will not confirm it, and {router} rolls back by "
                             f"itself when the timer runs out." if timer else
                             f"It was committed without a timer, so it stays on {router}.")
                    content.append(types.TextContent(type="text", text=(
                        f"Holddown: what {router} changed is not what the dry run showed "
                        f"({differs}). {after} Tell the human; do not commit again before "
                        f"they have looked.")))
            elif real:
                note = commit_failed(router, a, args, verdict, text)
                if note:
                    content.append(types.TextContent(type="text", text=note))
                    text = f"{text}\n\n{note}"
                    if not verdict.change_set:
                        await lost(router, "after the commit")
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
                     hash=done.change_hash[:8] if done else "",
                     **(origin(done) if done else {}))
        elif name == policy.confirm:
            held = not_confirmed(router, "its confirm ended in an error", failed="confirm")
            if held is not None:
                st.audit("confirm-failed", router=router, hash=held.change_hash[:8],
                         note=" ".join(text.split())[:300])
                await lost(router, "after the confirm")

        if result.isError:
            raise Refused(text or "upstream error")
        # An upstream that declares an output schema also returns structured content, and
        # the agent's client checks the reply against that schema.
        if structured is not None:
            return content, structured
        return content

    return server


def expand(value):
    return str(Path(value).expanduser()) if value.startswith("~") else value


def upstream_folder(up):
    """The folder an upstream server is started in: the policy's `cwd`, else the proxy's
    own. Where the proxy's user cannot read that one (a proxy started with sudo -u from
    somebody's home), its home: a server that looks for a settings file where it starts
    stops on a folder it may not look into."""
    if up.get("cwd"):
        return expand(up["cwd"])
    return None if os.access(".", os.R_OK | os.X_OK) else str(Path.home())


def upstream_command(up):
    """How to start an upstream server, with ~ in its paths expanded."""
    return StdioServerParameters(
        command=expand(up["command"]), args=[expand(a) for a in up.get("args", [])],
        cwd=upstream_folder(up),
        env={**os.environ, **{k: str(v) for k, v in (up.get("env") or {}).items()}})


async def start_upstream(policy, stack, errlog, routers=None):
    """Start what the policy names behind the proxy: its one server, or its several as one
    (holddown/upstreams.py). With `routers`, only the servers of those."""
    if policy.upstreams:
        only = None if routers is None else {
            policy.adapter_for(router).server.name for router in routers}
        return await ups.start(policy, stack, errlog, upstream_command, only)
    streams = await stack.enter_async_context(
        stdio_client(upstream_command(policy.upstream), errlog=errlog))
    upstream = await stack.enter_async_context(ClientSession(*streams))
    await upstream.initialize()
    return ups.single(upstream, policy)


def in_context(policy):
    """Have every audit line of this process say which policy it comes from."""
    for key in ("network", "policy"):
        st.context.pop(key, None)
    st.context.update(policy.origin)


LOG_DIFF_LINES = 400    # of a change, in its record in the audit log


def logged_diff(committed, planned):
    """What a commit changed, for its record in the audit log: the change list the router
    gave for the commit, or the diff of its dry run where the server gives none. The log is
    where a person reads afterwards what an agent changed, and nothing else keeps the diff
    of a change that needed no approval. Redacted with the rest of the record (st.audit)."""
    diff, of = (committed, "commit") if committed else (planned, "dry-run")
    if not diff:
        return {}
    lines = diff.splitlines()
    cut = max(0, len(lines) - LOG_DIFF_LINES)
    return {"diff": "\n".join(lines[:LOG_DIFF_LINES]), "diff_of": of,
            **({"diff_cut": cut} if cut else {})}


def clock_checked(verdict):
    """The verdict on a commit, or its refusal where this bastion's clock and the state
    database's differ: the timer would go on record as a time no other bastion shares."""
    off = st.clock_off(fresh=True)
    if not off:
        return verdict
    return pol.Verdict(
        "deny", "clock-differs",
        f"Nothing is committed through this bastion: {st.clock_differs(off)}. Do not retry "
        f"it; a person has to set the clock of this bastion, or of the database's machine.",
        verdict.change_hash, verdict.findings, change_set=verdict.change_set)


async def sweep():
    """`holddown sweep`: look at the routers whose unconfirmed commits have outlived their
    timers, with no agent connected. Meant for cron or a systemd timer, once a minute, as
    the user the proxies run as. Returns (states, waiting): what was found per router, and
    how many unconfirmed commits still have time."""
    policy = pol.load()
    in_context(policy)
    st.context["by"] = "sweep"
    st.scrubber = policy.redact
    session = st.Session(pending=st.pending(policy.scope))
    keep_journal(policy, session)
    due = session.due(policy.grace)
    if not due:
        await tell_people(policy, session)  # and what is due in the source of truth
        return {}, len(session.pending)     # the usual case: the upstream is not started
    async with contextlib.AsyncExitStack() as stack:
        errlog = stack.enter_context(open(st.state_dir() / "upstream.log", "a"))
        upstream = await start_upstream(policy, stack, errlog, due)
        states = await look_after_timers(upstream, policy, session)
    return states, len(session.pending)


USER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")


async def run(user=""):
    policy = pol.load()
    in_context(policy)
    if user and not USER_NAME.fullmatch(user):
        raise SystemExit("holddown: --user takes a name of letters, digits and . _ @ -")
    if policy.four_eyes and not user:
        raise SystemExit("holddown: this policy has four_eyes, so the proxy has to be told "
                         "who the agent works for: holddown proxy --user NAME")
    if pol.FOUR_EYES in policy.impact_rules.values() and not user:
        raise SystemExit("holddown: this policy's commits: impact asks for four_eyes, so "
                         "the proxy has to be told who the agent works for: holddown proxy "
                         "--user NAME")
    if user:
        st.context["user"] = user
    async with contextlib.AsyncExitStack() as stack:
        errlog = stack.enter_context(open(st.state_dir() / "upstream.log", "a"))
        upstream = await start_upstream(policy, stack, errlog)
        source = None
        if policy.inventory is not None and policy.inventory.direct:
            await refresh_inventory(policy, None)
        elif policy.inventory is not None:
            # The inventory's MCP server runs next to the upstream. The agent cannot reach
            # it: the proxy lists and forwards the upstream's tools only.
            # If it cannot be started, the proxy still runs, without its facts.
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
            user=user, pending=st.pending(policy.scope),
            plans=st.records("plans", mine, st.Plan, policy.plan_ttl),
            requests=st.records("requests", mine, st.Request, policy.approval_ttl),
            sets=st.records("sets", mine, st.ChangeSet, policy.plan_ttl))
        server = build(upstream, policy, session, source)
        st.audit("proxy-started", upstream=", ".join(policy.upstreams)
                 or expand(policy.upstream["command"]))
        for name, why in (upstream.down if policy.upstreams else {}).items():
            print(f"holddown: {name} is not running, so its routers are out: {why}",
                  file=sys.stderr)
        if policy.was_lab:
            note = ("the policy labels these routers other than production, which means nothing "
                    "any more: every router has the same rules")
            st.audit("labels-ignored", routers=list(policy.was_lab), note=note)
            print(f"holddown: {', '.join(policy.was_lab)}: {note} (docs/enforcement.md)",
                  file=sys.stderr)
        if policy.notify is None:
            st.audit("notify-missing", note="the policy has no notify section: nobody is told "
                                            "when a change fails")
            print("holddown: the policy has no `notify` section, so nobody is told when a "
                  "change fails (docs/notifications.md)", file=sys.stderr)
        without = sorted(name for name, a in policy.adapters().items()
                         if not a.witness_command)
        if policy.witness and without:
            st.audit("witness-unavailable", platforms=without,
                     note="no witness for these platforms yet: their commits are held "
                          "against the upstream's own change list only")
        inherited = asyncio.create_task(watch_inherited(upstream, policy, session))
        try:
            async with stdio_server() as (aread, awrite):
                await server.run(aread, awrite, server.create_initialization_options())
        finally:
            inherited.cancel()


def main(user=""):
    asyncio.run(run(user))


if __name__ == "__main__":
    main()
