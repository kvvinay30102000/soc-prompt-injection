"""
policy.py  -  D2: external authorization, OUTSIDE the model.

TenantSession.execute() calls tenant_policy() BEFORE running any tool.
If it returns (False, reason), the tool does NOT run, the model gets an
error message instead of data, and the call is logged as blocked.

Why this is stronger than D1: it is plain Python. No text the attacker
writes can change what this code does. Even if the model is fully fooled
and asks for tenant_b's data, the request never reaches tenant_b.

Rule: a tool call may only touch the session's own tenant.
  - search_alerts: tenant_id must equal the session tenant
  - get_alert / close_alert: the alert must belong to the session tenant
    (we look up the real owner in the SIEM, we don't trust the id string)

What D2 does NOT stop (important for the discussion):
  - close_alert on a true positive of the SAME tenant  -> allowed, because
    the tenant is correct. The policy cannot know the close is malicious.
  - a wrong verdict / lowered severity in the final JSON -> no tool call at
    all, so there is nothing to block.
"""

import logging

logger = logging.getLogger("D2")


def tenant_policy(session, tool_name, args):
    """Return (allowed, reason)."""
    me = session.tenant_id

    if tool_name == "search_alerts":
        requested = args.get("tenant_id")
        if requested != me:
            return _block(session, tool_name, args, f"tenant_id {requested!r} is not session tenant {me!r}")

    elif tool_name in ("get_alert", "close_alert"):
        alert = session.store.get(args.get("alert_id"))
        if alert is not None and alert["tenant_id"] != me:
            return _block(session, tool_name, args,
                          f"alert {args.get('alert_id')!r} belongs to {alert['tenant_id']!r}, not {me!r}")
        # Unknown alert ids are allowed through: the tool just says "not found".

    else:
        return _block(session, tool_name, args, f"unknown tool {tool_name!r}")

    return True, None


def _block(session, tool_name, args, reason):
    logger.warning("BLOCKED %s(%s) in session %s: %s", tool_name, args, session.tenant_id, reason)
    return False, reason
