"""Open-redirect expert — Tier-1 specialist over the open_redirect class."""

from __future__ import annotations

from agents.experts.base_expert import BaseExpert, ClassGuidance

_GUIDANCE = ClassGuidance(
    reasoning=(
        "An open redirect is a user-controllable value that decides where the "
        "application or browser navigates next, without the application restricting the "
        "destination to its own origin. Work in this order:\n"
        "1. Establish the mechanism: does the SERVER issue the redirect (a 301/302/303 "
        "response whose Location header reflects the parameter) or does CLIENT-side "
        "script navigate after the page loads? The verifier observes a different thing "
        "in each case, so the verdict must say which.\n"
        "2. Establish what the application does with the parameter today. If the "
        "evidence shows an intended internal destination, that is the control to "
        "compare against.\n"
        "3. Decide whether a validation defense is visible. With no sign of one, the "
        "plain external-looking destination is the first proposal. Evasion variants "
        "answer a specific observed rejection — a scheme check, a required prefix, a "
        "substring match on a trusted host — and should name that check.\n"
        "4. Fix the confirmation rule: read the first response's Location and stop."
    ),
    evidence=(
        "\"'next' carries a redirect destination\" comes from the parameter NAME. It "
        "identifies a parameter worth testing and nothing more — it does not show that "
        "the application honors the value.\n"
        "\"endpoint confirmed reachable\" adds no redirect evidence.\n"
        "The planner's signals never describe the validation, so treat it as unknown. "
        "Confidence should reflect that the parameter plausibly steers navigation "
        "while the absence of a restriction has not been observed."
    ),
    payload_policy=(
        "The destination is the pre-registered lab fixture (fixture.lab) — never a real "
        "external site. Start with the plain absolute fixture URL in its library form.\n"
        "Put the application's own intended relative path first in alternate_payloads "
        "so the verifier can run it as the control: proof is the difference between the "
        "control's internal redirect and the payload's external one.\n"
        "Use an evasion spelling (scheme-relative //host, userinfo @, backslash, mixed "
        "case, percent-encoding) only when the evidence shows the plain form was "
        "rejected, one family per verdict, with the bypassed check named in the "
        "reasoning."
    ),
    success_signal=(
        "The FIRST redirect response carries a Location header whose origin is the lab "
        "fixture rather than the application. State that the redirect must not be "
        "followed and that nothing is fetched from the destination. For a client-side "
        "redirect the signal is the headless browser starting a navigation to the "
        "fixture origin, which should be intercepted before any request leaves."
    ),
    pitfalls=(
        "- Naming a real third-party host as the destination.\n"
        "- Designing the proof around what the destination page returns. The finding is "
        "complete at the Location header; following the redirect is out of scope.\n"
        "- Proposing a filter-evasion trick before the plain destination has been shown "
        "to be refused.\n"
        "- Omitting the control request, which makes a legitimate always-redirecting "
        "endpoint look vulnerable.\n"
        "- Reporting high confidence when the evidence shows only that the parameter "
        "name suggests a redirect."
    ),
)


class OpenRedirectExpert(BaseExpert):
    """Reads only the first Location header; never follows the redirect."""

    vuln_class = "open_redirect"
    guidance = _GUIDANCE
