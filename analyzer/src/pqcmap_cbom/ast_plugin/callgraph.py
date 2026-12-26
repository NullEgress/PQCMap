"""Lightweight intra-repo call-graph builder tracing entrypoints to crypto sinks."""

from __future__ import annotations

from collections import deque

MAX_BFS_VISITS = 256
MAX_CHAIN_DEPTH = 6


def attach_call_chains(
    findings: list[dict],
    call_edges: dict[str, set[str]],
    entrypoints: set[str],
) -> list[dict]:
    """Attach shortest qualified caller->...->sink chain with cycle safety & memoization."""
    reverse: dict[str, list[str]] = {}
    for caller, callees in call_edges.items():
        for callee in callees:
            reverse.setdefault(callee, []).append(caller)
    for k in reverse:
        reverse[k].sort()

    memo: dict[str, list[str]] = {}

    def resolve_chain(enclosing: str) -> list[str]:
        if enclosing in memo:
            return memo[enclosing]
        if enclosing in entrypoints:
            memo[enclosing] = [enclosing]
            return [enclosing]

        queue: deque[list[str]] = deque([[enclosing]])
        visited = {enclosing}
        best = [enclosing]
        visits = 0

        while queue and visits < MAX_BFS_VISITS:
            path = queue.popleft()
            visits += 1
            head = path[0]
            if head in entrypoints:
                best = path
                break
            if len(path) >= MAX_CHAIN_DEPTH:
                if len(path) > len(best):
                    best = path
                continue
            expanded = False
            for parent in reverse.get(head, ()):
                if parent not in visited:
                    visited.add(parent)
                    expanded = True
                    queue.append([parent, *path])
            if not expanded and len(path) > len(best):
                best = path

        memo[enclosing] = best
        return best

    out: list[dict] = []
    for f in findings:
        enclosing = f.get("enclosing_key") or f.get("enclosing_func") or ""
        sym = f.get("symbol") or ""
        chain = list(resolve_chain(enclosing)) if enclosing else []
        display = [part.split("::", 1)[-1] for part in chain]
        if sym and (not display or display[-1] != sym):
            display.append(sym)
        item = dict(f)
        item["call_chain"] = display
        out.append(item)
    return out
