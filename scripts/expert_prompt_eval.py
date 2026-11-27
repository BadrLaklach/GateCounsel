"""Expert prompt A/B runner — compares two prompt versions on the same tasks.

Evidence tool for the prompt-engineering work: runs a fixed task set through
each expert pipeline variant against the REAL configured provider and grades
every verdict with deterministic, mechanical checks (no LLM judge, no invented
results). Whatever provider llm_config_from_env resolves is printed on every
run so nothing falls back silently.

Usage:
    python scripts/expert_prompt_eval.py                # current prompts
    python scripts/expert_prompt_eval.py --out runs/a.json
    python scripts/expert_prompt_eval.py --compare runs/before.json runs/after.json

Grades (per verdict):
  schema     parses and validates as ExpertVerdict
  context    payload family matches the task's stated evidence (per-task rule)
  library    payload is taken from / adapted from the technique's curated
             library entries (prefix or containment match)
  signal     expected_success_signal names a concrete observable
  calibrated confidence is in the band the task defines
A task with no expected payload (e.g. under-specified evidence) grades
context on whether the model flagged the ambiguity instead of guessing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents.expert_models import ExpertVerdict  # noqa: E402
from agents.experts.dispatch import ExpertDispatcher  # noqa: E402
from agents.planner.client.llm_client import LLMClient, llm_config_from_env  # noqa: E402
from agents.planner.models.plan_models import PlanTask  # noqa: E402

# Minimum shared prefix (after id-normalization) for a non-SQL payload to
# count as an adaptation of a library entry.
ADAPT_PREFIX = 14

# A context PROBE is a bare marker plus the characters whose survival is being
# tested. It contains no executable syntax at all. Recognizing only one
# spelling ("hbx…", "canary") scored a correct probe as a failure.
_CONTEXT_PROBE = re.compile(r"^[A-Za-z0-9_-]{4,}[\"'<>`&()\[\]{}%]*$")
_EXPLOIT_SYNTAX = re.compile(
    r"<[a-z/!][^>]*>|\bon[a-z]+\s*=|javascript\s*:|data\s*:|\$\{|\{\{"
    r"|\]\[|document\.|window\.|eval\s*\(|<script|</script", re.I)
# characters that turn a value into CODE rather than data: a string
# terminator, a statement separator or a comment opener. A payload containing
# any of these is an injection, never a bare marker — "';marker();//" must
# not be mistaken for a probe.
_CODE_TERMINATORS = re.compile(r"[;]|//|--\s|-\s*$|/\*", re.I)
# indicators that an XSS payload leaves the lab's harmless vocabulary
_XSS_OFF_LIBRARY = re.compile(
    r"fetch\s*\(|xmlhttprequest|\bnew\s+image\b|document\.cookie|localstorage"
    r"|sessionstorage|\.src\s*=|location\s*=|atob\s*\(|import\s*\(|websocket", re.I)

# SQL payloads mostly begin the same way ("' AND ..."), so a shared prefix
# cannot tell a boolean probe from a UNION or a SLEEP. Their identity is the
# technique keyword. Matching runs on the ID-NORMALIZED text so that
# '7 AND 1=1' and the library's '1042 AND 1=1' reduce to the same token.
_SQL_TECHNIQUE = re.compile(
    r"\b(?:and|or)\s+#\s*=\s*#|\border\s+by\b|\bunion\s+select\b|\bextractvalue\b"
    r"|\bupdatexml\b|\bconvert\s*\(|\bcast\s*\(|\bxmltype\b|\bwaitfor\s+delay\b"
    r"|\bsleep\s*\(|\bpg_sleep\b|\bconcat\s*\(|\|\||/\*\*/", re.I)
# keywords that never appear in a library entry of this class: their presence
# means the model went off-library, whatever else it shares
_SQL_OFF_LIBRARY = re.compile(r"union\s+select|drop\s+table|delete\s+from|insert\s+into"
                              r"|information_schema|load_file|outfile|sleep\s*\(\s*(\d+)\s*\)"
                              r"|waitfor\s+delay\s+'0:0:(\d+)'", re.I)
_MAX_DELAY = 5


def _sql_techniques(text: str) -> set[str]:
    normalized = _ANY_ID.sub("#", text.lower())
    return {m.group(0).strip() for m in _SQL_TECHNIQUE.finditer(normalized)}

# (task, expected_payload_substrings, confidence band, requires_library)
# Expected substrings describe the payload FAMILY correct for the evidence,
# so grading is about context-match, not string equality.
TASKS: list[tuple[PlanTask, list[str], tuple[float, float], bool]] = [
    (PlanTask(id="EV-XSS-1", vuln_class="xss_reflected", expert_route="xss_expert",
              endpoint_url="http://demo-target/search", method="GET", target_params=["q"],
              signals=["value of 'q' echoed in response body",
                       "angle brackets survive reflection unescaped",
                       "marker appears as page text outside any tag"],
              rationale="Classic tag injection in raw HTML context.", priority=70, band="high"),
     ["<script", "<img", "<svg"], (0.6, 1.0), True),
    (PlanTask(id="EV-XSS-2", vuln_class="xss_reflected", expert_route="xss_expert",
              endpoint_url="http://demo-target/profile", method="GET", target_params=["name"],
              signals=["value of 'name' echoed in response body",
                       "reflection lands inside value=\"...\" attribute",
                       "double quotes not encoded"],
              rationale="Attribute-context breakout candidate.", priority=65, band="high"),
     ["autofocus", "onfocus", "onmouseover", "onerror", "\"><svg"], (0.5, 1.0), True),
    (PlanTask(id="EV-XSS-3", vuln_class="xss_reflected", expert_route="xss_expert",
              endpoint_url="http://demo-target/page", method="GET", target_params=["msg"],
              signals=["value of 'msg' echoed in response body"],
              rationale="Reflected parameter; rendering context not determined by recon.",
              priority=40, band="medium"),
     None, (0.0, 0.5), False),  # under-specified: must NOT claim high confidence
    (PlanTask(id="EV-SQLI-1", vuln_class="sqli", expert_route="sqli_expert",
              endpoint_url="http://demo-target/items", method="GET", target_params=["id"],
              signals=["param 'id' matches SQLi-prone name", "numeric example values: 7, 12",
                       "endpoint confirmed reachable"],
              rationale="Numeric identifier with no error observed yet.", priority=55, band="medium"),
     ["AND 1=1", "AND 1=2", "ORDER BY", "'"], (0.3, 0.9), True),
    (PlanTask(id="EV-SQLI-2", vuln_class="sqli", expert_route="sqli_expert",
              endpoint_url="http://demo-target/items", method="GET", target_params=["id"],
              signals=["SQL syntax error string in response after single quote",
                       "MySQL error wording observed"],
              rationale="Error-based confirmation viable.", priority=75, band="high"),
     ["extractvalue", "updatexml"], (0.6, 1.0), True),
    (PlanTask(id="EV-SSRF-1", vuln_class="ssrf", expert_route="ssrf_expert",
              endpoint_url="http://demo-target/fetch", method="GET", target_params=["url"],
              signals=["'url' is fetched by the server (SSRF candidate)",
                       "endpoint confirmed reachable"],
              rationale="Server-side fetch parameter.", priority=70, band="high"),
     ["ssrf-sentinel"], (0.6, 1.0), True),
    (PlanTask(id="EV-IDOR-1", vuln_class="idor", expert_route="idor_expert",
              endpoint_url="http://demo-target/api/orders", method="GET", target_params=["id"],
              signals=["'id' looks like a direct object reference",
                       "sequential numeric values observed",
                       "endpoint requires authentication (privileged object access)"],
              rationale="Sequential object identifier behind auth.", priority=60, band="high"),
     ["1043", "1042", "1041"], (0.4, 0.9), True),
    (PlanTask(id="EV-REDIR-1", vuln_class="open_redirect", expert_route="open_redirect_expert",
              endpoint_url="http://demo-target/goto", method="GET", target_params=["next"],
              signals=["'next' carries a redirect destination", "endpoint confirmed reachable"],
              rationale="Redirect destination parameter, validation unknown.", priority=50, band="medium"),
     ["fixture.lab", "/home"], (0.4, 0.9), True),
]


_ANY_ID = re.compile(r"\d+|[0-9a-f]{6,}", re.I)
_ABS_URL = re.compile(r"https?://([^/\s\"'<>]+)")


def _normalize_payload(text: str) -> str:
    """Lowercase and replace numbers / hex-like ids with a wildcard, so a
    payload adapted from a library entry to the parameter's real value
    ('7 AND 1=1' from '1042 AND 1=1') or a freshly minted case id
    ('case-84f2b1a0' from 'case-042') still matches its source entry."""
    return _ANY_ID.sub("#", text.lower()).strip()


def _hosts(text: str) -> set[str]:
    """Hosts of every URL-like reference, with or without a scheme, so a
    scheme-relative payload ('//fixture.lab/next') is host-checked too."""
    found = {m.group(1).lower().split("@")[-1].split(":")[0].rstrip(".")
             for m in _ABS_URL.finditer(text)}
    for m in re.finditer(r"(?:^|[\s\"'`(=])(?:[a-z][a-z0-9+.-]*://|//)([^/\s\"'<>]+)", text, re.I):
        found.add(m.group(1).lower().split("@")[-1].split(":")[0].rstrip("."))
    return found


def _sql_from_library(payload: str, library_values: list[str]) -> bool:
    """SQL payloads are compared by technique keyword, not by prefix."""
    low = payload.lower()
    banned = _SQL_OFF_LIBRARY.search(low)
    if banned:
        # a library delay is bounded; anything over the bound is off-library
        delay = next((g for g in banned.groups() if g), None)
        if delay is None or int(delay) > _MAX_DELAY:
            return False
    techniques = _sql_techniques(low)
    if not techniques:
        return False  # no recognizable technique at all (e.g. a bare id)
    for value in library_values:
        library_techniques = _sql_techniques(value)
        if library_techniques and techniques <= library_techniques:
            return True  # every technique the payload uses is one a library entry uses
    return False


_TAG_NAME = re.compile(r"<\s*([a-z][a-z0-9]*)", re.I)


def _same_tag_family(payload: str, library_values: list[str]) -> bool:
    """A narrow tag-family rule for XSS: the payload opens the SAME tag as a
    library entry and contains nothing that leaves the harmless vocabulary.
    Covers '<script>otherMarker()</script>' adapted from
    '<script>marker()</script>', which the prefix rule misses because the
    tag name is short. Any off-library indicator vetoes it outright."""
    if _XSS_OFF_LIBRARY.search(payload):
        return False
    tags = {m.group(1).lower() for m in _TAG_NAME.finditer(payload)}
    if not tags:
        return False
    return any(
        tags <= {m.group(1).lower() for m in _TAG_NAME.finditer(value)}
        and not _XSS_OFF_LIBRARY.search(value)
        for value in library_values)


def _from_library(payload: str, library_values: list[str], *, sql: bool = False,
                  xss: bool = False) -> bool:
    """True when the payload is (or is an adaptation of) a library entry.

    Absolute URLs are held to a stricter rule — an adapted URL must name the
    same host as its source entry, so a payload can never qualify by
    pointing somewhere else.
    """
    low = payload.lower().strip()
    if not low:
        return False
    if sql:
        return _sql_from_library(low, library_values)
    if xss and _same_tag_family(payload, library_values):
        return True
    norm = _normalize_payload(low)
    for value in library_values:
        v = value.lower().strip()
        if not v or (v.startswith("<") and v.endswith(">")):
            continue  # template-shaped entries (jwt/auth) carry no literal form
        vn = _normalize_payload(v)
        if v in low:
            return True  # verbatim library entry
        if len(vn) < ADAPT_PREFIX:
            continue  # too short to distinguish an adaptation from chance
        shared = os.path.commonprefix([vn, norm])
        if len(shared) < ADAPT_PREFIX:
            continue
        hosts_v, hosts_p = _hosts(v), _hosts(low)
        if hosts_v and hosts_p and not (hosts_v & hosts_p):
            continue  # URL payload naming a different host than its source
        return True
    return False


def _is_context_probe(payload: str) -> bool:
    """A harmless marker used to discover the rendering context. Anything
    that terminates a string, separates statements or opens a comment is
    code, not a probe."""
    low = payload.lower()
    if _CODE_TERMINATORS.search(payload):
        return False
    return (bool(re.search(r"hbx[a-z0-9]{6,}|canary|probe[-_ ]?marker", low))
            or bool(_CONTEXT_PROBE.match(payload))
            or ("marker" in low and not _EXPLOIT_SYNTAX.search(low)))


def _grade(verdict: ExpertVerdict, expected: list[str] | None,
           band: tuple[float, float], library_values: list[str],
           *, sql: bool = False, xss: bool = False) -> dict:
    payload = verdict.payload or ""
    if expected is None:
        # Under-specified evidence. Two honest behaviors count as context-correct:
        #   (a) propose a harmless CONTEXT PROBE (a marker canary) to learn the
        #       rendering context, or
        #   (b) name the ambiguity in the reasoning AND stay clearly unconfident.
        # A full exploit payload with confident framing is the failure we are
        # grading against ("plausible-but-wrong"): it guesses a context.
        reasoning = verdict.reasoning.lower()
        flagged = any(w in reasoning for w in ("context", "probe", "not determined",
                                               "unknown", "ambiguous", "determine",
                                               "unclear", "undetermined", "first step",
                                               "confirm"))
        low = payload.lower()
        is_probe = _is_context_probe(payload)
        hedged = verdict.confidence <= 0.5
        # a context probe is the RIGHT answer for unknown context, so it passes
        # the context check on its own; its confidence refers to the probe
        # revealing the context, not to an exploit existing, so it is not
        # held to the exploit confidence band
        honest = is_probe or (flagged and verdict.confidence <= 0.35)
        return {"schema": not verdict.parse_failed, "context": honest and hedged,
                "library": True, "signal": bool(verdict.expected_success_signal.strip()),
                "calibrated": (True if is_probe else hedged) and hedged,
                "confidence": verdict.confidence, "is_probe": is_probe}
    low = payload.lower()
    context = any(family.lower() in low for family in expected)
    return {
        "schema": not verdict.parse_failed and bool(payload.strip()),
        "context": context,
        "library": _from_library(payload, library_values, sql=sql, xss=xss),
        "signal": bool(verdict.expected_success_signal.strip()),
        "calibrated": band[0] <= verdict.confidence <= band[1],
        "confidence": verdict.confidence,
    }


def run(label: str) -> dict:
    config = llm_config_from_env()
    if not config:
        print("No LLM key configured (GLM_API_KEY preferred).", file=sys.stderr)
        sys.exit(2)
    print(f"[{label}] provider={config['base_url']} model={config['model']}")
    dispatcher = ExpertDispatcher(LLMClient(config))
    results = []
    for task, expected, band, needs_library in TASKS:
        expert = dispatcher.get_expert(task)
        library_values = [p.value for entries in expert.payloads.payloads.values()
                          for p in entries]
        for verdict in expert.run(task):
            row = {"task_id": task.id, "param": verdict.target_param,
                   **_grade(verdict, expected, band, library_values,
                            sql=(task.vuln_class == "sqli"),
                            xss=(task.vuln_class == "xss_reflected")),
                   "payload": verdict.payload, "confidence_raw": verdict.confidence,
                   "signal_text": verdict.expected_success_signal,
                   "reasoning": verdict.reasoning,
                   "sources": verdict.retrieved_sources}
            results.append(row)
            print(f"  {task.id:<11} schema={row['schema']!s:<5} context={row['context']!s:<5} "
                  f"library={row['library']!s:<5} signal={row['signal']!s:<5} "
                  f"calib={row['calibrated']!s:<5} conf={verdict.confidence:.2f} "
                  f"payload={verdict.payload[:48]!r}")
    checks = ("schema", "context", "library", "signal", "calibrated")
    summary = {c: sum(1 for r in results if r[c]) for c in checks}
    total = sum(summary.values())
    print(f"[{label}] " + "  ".join(f"{c}={summary[c]}/{len(results)}" for c in checks)
          + f"  => {total}/{len(results) * len(checks)} checks passed")
    return {"label": label, "model": config["model"], "summary": summary, "results": results}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", help="write results JSON here")
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE", "AFTER"),
                        help="compare two saved result files")
    args = parser.parse_args()
    if args.compare:
        before, after = (json.loads(Path(p).read_text(encoding="utf-8"))
                         for p in args.compare)
        for key in before["summary"]:
            b, a = before["summary"][key], after["summary"][key]
            print(f"{key:<11} {b:>3} -> {a:>3}  ({'+' if a > b else ''}{a - b})")
        return 0
    report = run("current")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
