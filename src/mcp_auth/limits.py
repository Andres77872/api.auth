"""Per-minute limits of the built-in MCP. docs/USAGE/oauth/reference.md repeats these numbers.

A verified caller is a user plus a client application, whatever tokens, grants or
projects it uses. Only failed or missing credentials count against a network.
"""

# Protect the grant, account and tool-policy lookups from repeated invalid tokens.
MCP_FAILURES_PER_MINUTE = 30
# Protect the reads that verify every request, whatever it asks for. It is higher than
# the read limit so that a caller out of reads can still request a change.
MCP_REQUESTS_PER_MINUTE = 240
# Protect the application's own queries: tool listings and read-only operations.
MCP_READS_PER_MINUTE = 120
# Protect the approval queue and the person who reviews it.
MCP_WRITES_PER_MINUTE = 30
# Protect application data. Only an approved change reaches this limit.
MCP_APPLIES_PER_MINUTE = 10

BUDGETS = {
    "request": MCP_REQUESTS_PER_MINUTE,
    "read": MCP_READS_PER_MINUTE,
    "write": MCP_WRITES_PER_MINUTE,
    "apply": MCP_APPLIES_PER_MINUTE,
}


def charge(limiter, identity, budget):
    limiter.check_mcp_call(
        budget=budget, user_hash=identity["sub"], client_id=identity["client_id"], limit=BUDGETS[budget]
    )


def check_network(limiter, address, *, failed=False):
    """`address` is the peer the server resolved, never a forwarded header."""
    limiter.check_mcp_failures(
        action="tools", ip_address=address, record=failed, limit=MCP_FAILURES_PER_MINUTE, window_seconds=60
    )
