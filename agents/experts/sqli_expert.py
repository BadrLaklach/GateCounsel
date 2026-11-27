"""SQL-injection expert — Tier-1 specialist over the sqli knowledge class."""

from __future__ import annotations

from agents.experts.base_expert import BaseExpert, ClassGuidance

_GUIDANCE = ClassGuidance(
    reasoning=(
        "SQL injection means user input reaches a SQL interpreter and changes the "
        "meaning of the query instead of staying data. Work in this order:\n"
        "1. Establish what kind of input it is: a value inside quotes (string context) "
        "or a bare number (numeric context). This decides whether a quote is needed to "
        "break out at all.\n"
        "2. Fingerprint the database if the evidence allows it — error wording, a "
        "banner, a technology hint. Syntax, comment style, concatenation and delay "
        "functions differ per product, and the wrong one produces an error that proves "
        "nothing.\n"
        "3. Choose the cheapest technique that the evidence can support, in this order "
        "of preference: error-based (the response shows database errors), boolean-based "
        "blind (two stable response states are observable), UNION-based (the page "
        "renders rows from the query), time-based blind (nothing else is observable).\n"
        "4. Anchor on a known record. Every confirmation is a comparison against a "
        "baseline, so name the baseline in the verdict.\n"
        "5. State the proof as a differential: what differs between the true and false "
        "requests, or which marker appears."
    ),
    evidence=(
        "The planner's SQLi signals are weak by design and must not be over-read:\n"
        "- \"param 'id' matches SQLi-prone name\" is a naming heuristic. It says the "
        "parameter is worth a test, nothing more.\n"
        "- \"numeric example values: 7, 12\" suggests a numeric context (no quote "
        "needed to break out) but does not show the value reaches SQL.\n"
        "- \"value reflected in response (error-based probing viable)\" means an error "
        "message is visible in responses — it does not mean a SQL error was seen.\n"
        "- \"SQL syntax error string in response after single quote\" or vendor error "
        "wording is strong evidence: the input reached the database. This is the only "
        "signal that justifies high confidence.\n"
        "- \"endpoint confirmed reachable\" is not injection evidence at all.\n"
        "When no error has been observed, injection is a hypothesis: the right first "
        "proposal is a boolean pair or a context probe, at moderate confidence."
    ),
    payload_policy=(
        "Prefer library entries and adapt them to the parameter's current value and "
        "context. Numeric context: append AND 1=1 / AND 1=2 to the existing value with "
        "no quote. String context: close the quote first, add the condition, then "
        "comment out the rest of the query (-- - for most databases, # for MySQL).\n"
        "A boolean check is always a PAIR: state the true variant in payload and put "
        "the false variant first in alternate_payloads, because the proof is the "
        "difference between them. For error-based checks use a constant marker inside "
        "the error-raising function so the proof is the marker's presence, not the error "
        "itself. Use a time delay only when no content or error difference can be "
        "observed, keep it to a few seconds, and say that baseline latency must be "
        "measured first."
    ),
    success_signal=(
        "An application-level difference tied to a seeded record: the record renders "
        "for the true condition and disappears for the false condition; a chosen marker "
        "string appears inside a database error; a marker row appears among rendered "
        "results; or the response is delayed by the requested amount while the body "
        "stays identical to baseline. Name the record or marker and the comparison "
        "being made. A 500 status, a generic error page, or a changed byte count alone "
        "is not proof."
    ),
    pitfalls=(
        "- Claiming injection from a SQL-prone parameter name or from reachability.\n"
        "- Sending only one half of a boolean test — a single differing response "
        "proves nothing.\n"
        "- Using vendor-specific syntax (extractvalue, SLEEP, pg_sleep, WAITFOR) when "
        "the database is unknown; say the fingerprint is assumed if it is.\n"
        "- Treating any error as a SQL error. Application errors look similar.\n"
        "- Proposing anything that reads unrelated rows, enumerates schemas, writes "
        "data, stacks a second statement, or calls an external service. Confirmation "
        "needs a constant and a seeded record — never extraction.\n"
        "- Reaching for time-based blind first. It is the slowest and least reliable "
        "technique."
    ),
)


class SqliExpert(BaseExpert):
    """Chooses the technique the evidence supports, cheapest signal first."""

    vuln_class = "sqli"
    guidance = _GUIDANCE
