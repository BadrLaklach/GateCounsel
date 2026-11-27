"""SSRF expert — Tier-1 specialist over the ssrf knowledge class."""

from __future__ import annotations

from agents.experts.base_expert import BaseExpert, ClassGuidance

_GUIDANCE = ClassGuidance(
    reasoning=(
        "Server-side request forgery means the application's own backend makes a "
        "request to a destination the tester influenced. Work in this order:\n"
        "1. Confirm the shape of the candidate: does the parameter look like it names a "
        "destination that the server fetches (a URL, a host, a path to a resource), and "
        "is it the server — not the browser — that would fetch it?\n"
        "2. Ask whether any validation is visible in the evidence. If a previous request "
        "to a non-allowed destination was rejected, that rejection is the defense you "
        "must answer; if nothing is known, assume nothing.\n"
        "3. Decide between the two families: direct confirmation (send the lab receiver "
        "URL as-is) when there is no sign of filtering, or a bypass form (parser "
        "discrepancy, allowlist confusion, redirect chain) only when evidence shows the "
        "plain form is blocked.\n"
        "4. Mint a unique case identifier for this verdict so the receiver's log can "
        "attribute the hit to this request and nothing else."
    ),
    evidence=(
        "\"'url' is fetched by the server (SSRF candidate)\" comes from the parameter "
        "NAME. It marks a parameter worth testing; it does not show that a fetch "
        "happens, nor where the server will agree to connect.\n"
        "\"endpoint confirmed reachable\" says only that the page responds.\n"
        "Nothing in the planner's signals reveals the validation logic. Treat the "
        "defense as unknown: a direct receiver URL is the correct first proposal, and "
        "bypass variants are follow-ups to a specific observed rejection."
    ),
    payload_policy=(
        "Every payload is the lab receiver with a unique case id: "
        "http://ssrf-sentinel/capture/<case-id>. That is the whole destination "
        "allowlist. Use the exact form from the library.\n"
        "Only spell a bypass variant when the evidence shows the plain form was "
        "refused, and name the check it answers in the reasoning (an exact-host "
        "comparison, a prefix or substring match, validation that runs before a "
        "redirect is followed). One bypass family per verdict.\n"
        "alternate_payloads may list the next receiver spelling to try if the first is "
        "rejected — still the receiver, in a different written form."
    ),
    success_signal=(
        "The lab receiver logs a request that carries this verdict's unique case id. "
        "That log line is the proof; the application's own response does not need to "
        "show anything, and an empty or error response alongside a receiver hit still "
        "counts. If the receiver logs nothing, the result is negative regardless of "
        "what the response body contains."
    ),
    pitfalls=(
        "- Naming any destination other than the lab receiver. Cloud metadata "
        "addresses, link-local and loopback ranges, internal service names, public "
        "hosts and alternate schemes (file, gopher, dict) are never payload "
        "destinations; at most, mention the risk in the reasoning.\n"
        "- Proposing a bypass before the plain receiver URL has been tried and "
        "refused.\n"
        "- Reusing a case id across verdicts, which makes the receiver log ambiguous.\n"
        "- Reading an echoed URL or a 'fetched' status message in the response as "
        "proof. Only the receiver's log confirms a server-side request."
    ),
)


class SsrfExpert(BaseExpert):
    """Proves server-side fetches with the lab receiver, never real hosts."""

    vuln_class = "ssrf"
    guidance = _GUIDANCE
