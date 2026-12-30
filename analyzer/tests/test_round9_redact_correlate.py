"""Round 9 adversarial gate tests for linear-time Redactor punctuation trimming (R8B-P1-01)."""

from __future__ import annotations

import gc
import statistics
import time

from pqcmap_cbom.redact import (
    Redactor,
    _strip_outer_at_token_punct,
    _trim_uri_token,
)


def _ref_is_wrapping_pair(text: str, opener: str, closer: str) -> bool:
    if len(text) < 2 or text[0] != opener or text[-1] != closer:
        return False
    if opener == closer:
        return text.count(opener) == 2
    depth = 0
    for idx, ch in enumerate(text):
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return idx == len(text) - 1
    return False


def _ref_strip_outer_at_token_punct(raw: str) -> tuple[str, str, str]:
    pairs = (("(", ")"), ("[", "]"), ("{", "}"), ("<", ">"), ('"', '"'), ("'", "'"), ("`", "`"))
    open_to_close = {"(": ")", "[": "]", "{": "}", "<": ">"}
    close_to_open = {")": "(", "]": "[", "}": "{", ">": "<"}
    lead = ""
    trail = ""
    core = raw
    while core:
        peeled = False
        for opener, closer in pairs:
            if _ref_is_wrapping_pair(core, opener, closer):
                inner = core[1:-1]
                if "@" in inner:
                    lead += opener
                    trail = closer + trail
                    core = inner
                    peeled = True
                    break
        if peeled:
            continue
        last = core[-1]
        if last in ".,;:!?" and "@" in core[:-1]:
            trail = last + trail
            core = core[:-1]
            continue
        if last in "\"'`" and core.count(last) == 1 and "@" in core[:-1]:
            trail = last + trail
            core = core[:-1]
            continue
        if last in close_to_open:
            opener = close_to_open[last]
            if core.count(last) > core.count(opener) and "@" in core[:-1]:
                trail = last + trail
                core = core[:-1]
                continue
        first = core[0]
        if first in ",;:" and "@" in core[1:]:
            lead += first
            core = core[1:]
            continue
        if first in "\"'`" and core.count(first) == 1 and "@" in core[1:]:
            lead += first
            core = core[1:]
            continue
        if first in open_to_close:
            closer = open_to_close[first]
            if core.count(first) > core.count(closer) and "@" in core[1:]:
                lead += first
                core = core[1:]
                continue
        break
    return lead, core, trail


def _ref_trim_uri_token(raw: str) -> tuple[str, str]:
    uri = raw
    tail = ""
    while uri:
        ch = uri[-1]
        if (
            ch in ".,;:!?"
            or (ch == ")" and uri.count(")") > uri.count("("))
            or (ch == "]" and uri.count("]") > uri.count("["))
            or (ch == "}" and uri.count("}") > uri.count("{"))
        ):
            uri = uri[:-1]
            tail = ch + tail
        else:
            break
    return uri, tail


def test_r8b_p1_01_linear_helpers_match_reference_semantics() -> None:
    edge_at_cases = (
        "",
        "@",
        "no-at-sign",
        "([a@b.com])",
        "((a@b.com))",
        "({<a@b.com>})",
        "(a@b.com)(c@d.com)",
        "((a@b.com)",
        "(((a@b.com))",
        "a@b.com)))",
        ")(a@b.com)",
        "([a@b.com)]",
        '"alice@b.com"',
        '"alice@b.com"extra"',
        "alice@b.com'",
        "alice@[2001:db8::1]",
        "(alice@[2001:db8::1])",
        "((alice@[2001:db8::1])),",
        ",;:(alice@b.com)!?.",
    )
    for sample in edge_at_cases:
        assert _strip_outer_at_token_punct(sample) == _ref_strip_outer_at_token_punct(sample), (
            sample
        )

    edge_uri_cases = (
        "",
        "https://corp.internal/dir(1)/secret_leaf)",
        "https://corp.internal/dir(1)))",
        "https://corp.internal/a[0]]",
        "https://corp.internal/a{0}}.,;:",
        "https://corp.internal/dir(1)(2))",
        ")))...",
    )
    for sample in edge_uri_cases:
        assert _trim_uri_token(sample) == _ref_trim_uri_token(sample), sample

    alphabet = "()[]{}<>\"'`.,;:!?a@"
    n_alpha = len(alphabet)
    state = 9001
    for _ in range(500):
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        length = 1 + (state % 24)
        chars: list[str] = []
        for _ in range(length):
            state = (1103515245 * state + 12345) & 0x7FFFFFFF
            chars.append(alphabet[state % n_alpha])
        tok = "".join(chars)
        assert _strip_outer_at_token_punct(tok) == _ref_strip_outer_at_token_punct(tok), tok
        assert _trim_uri_token(tok) == _ref_trim_uri_token(tok), tok


def test_r8b_p1_01_redactor_linear_time_dos_gate() -> None:
    def _make_inputs(size: int) -> tuple[str, str, str]:
        half = size // 2
        return (
            "(" * half + "alice@corp.internal" + ")" * half,
            "alice@corp.internal" + ")" * size,
            "https://secret.corp.internal/api" + ")" * size,
        )

    # Warm up Redactor caches / code paths with a tiny input.
    warm_red = Redactor("k-warm")
    for s in _make_inputs(64):
        warm_red.text(s)

    inputs_15k = _make_inputs(15_000)
    inputs_60k = _make_inputs(60_000)

    red_15k = Redactor("k")
    red_60k = Redactor("k")
    samples_15k: list[float] = []
    samples_60k: list[float] = []
    out_balanced = out_at_trail = out_uri_trail = ""
    for _ in range(5):
        gc.collect()
        t0_15k = time.process_time()
        for s in inputs_15k:
            red_15k.text(s)
        samples_15k.append(time.process_time() - t0_15k)

        gc.collect()
        t0_60k = time.process_time()
        out_balanced, out_at_trail, out_uri_trail = (red_60k.text(s) for s in inputs_60k)
        samples_60k.append(time.process_time() - t0_60k)

    elapsed_15k = statistics.median(samples_15k)
    elapsed_60k = statistics.median(samples_60k)

    # Zero cleartext leaks across all 3 adversarial 60 KB payloads.
    for out in (out_balanced, out_at_trail, out_uri_trail):
        for leak in ("alice", "secret", "corp"):
            assert leak not in out

    # Balanced and trailing delimiters must remain intact.
    assert out_balanced.startswith("(" * 30_000)
    assert out_balanced.endswith(")" * 30_000)
    assert out_at_trail.endswith(")" * 60_000)
    assert out_uri_trail.startswith("https://")
    assert out_uri_trail.endswith(")" * 60_000)

    # Strict O(N) runtime ceiling (< 100 ms combined) and sub-quadratic scaling (< 6x for 4x size).
    assert elapsed_60k < 0.100, f"60 KB combined runtime too slow: {elapsed_60k * 1000:.2f} ms"
    ratio = elapsed_60k / max(elapsed_15k, 1e-6)
    assert ratio < 6.0, (
        f"Non-linear scaling detected: T(60KB)={elapsed_60k * 1000:.2f} ms, "
        f"T(15KB)={elapsed_15k * 1000:.2f} ms, ratio={ratio:.2f}x"
    )
