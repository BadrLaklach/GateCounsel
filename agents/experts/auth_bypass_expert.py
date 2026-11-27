"""Auth-bypass expert — Tier-1 specialist over the auth_bypass class."""

from __future__ import annotations

from agents.experts.base_expert import BaseExpert, ClassGuidance

_GUIDANCE = ClassGuidance(
    reasoning=(
        "An authentication or authorization bypass lets a request reach protected "
        "functionality without valid authority for it. Work in this order:\n"
        "1. Classify the gate from the status evidence. A protected route that answers "
        "401/403 without credentials has SOME gate. The question is what kind: does it "
        "require any valid session (presence), does it require elevated claims "
        "(privilege), or is it only enforced on one route spelling or verb (routing)?\n"
        "2. Choose the family that fits the gate and the session available: no session "
        "at all -> request the route directly, and try alternate spellings and read-only "
        "verbs. A valid low-privilege session -> tamper exactly one client-visible "
        "privilege value.\n"
        "3. Pick the single variation most likely to be forgotten by the developer: the "
        "data route behind a protected page, a trailing slash or encoded path, a HEAD "
        "request, a role field in a profile update.\n"
        "4. Name the protected fixture content that proves the gate was passed."
    ),
    evidence=(
        "\"endpoint returned 401/403 anonymously (auth boundary)\" proves a gate exists "
        "for an anonymous request. It is the starting point for a bypass attempt, not "
        "evidence of a flaw.\n"
        "\"endpoint flagged auth_required by recon\" marks the route as protected with "
        "no detail about the check.\n"
        "\"operator session available for authenticated comparison\" means both the "
        "anonymous and the authenticated view can be compared, which makes tampering "
        "and differential tests possible.\n"
        "No signal shows a control is missing. A bypass is a hypothesis until protected "
        "content is actually served to a request lacking authority, so confidence stays "
        "low to moderate."
    ),
    payload_policy=(
        "State the request variation exactly: the path spelling, the verb, or the field "
        "and value to change. Use the library's lab-bounded forms. Direct access and "
        "path or verb variations are read-only. For privilege-value tampering, change "
        "exactly one value (role, isAdmin) and nothing else in the request or session.\n"
        "alternate_payloads should be the next spelling or family to try, in order of "
        "likelihood. Anything that would create, modify or delete data, or perform an "
        "administrative action, is not a payload: flag it for human review instead."
    ),
    success_signal=(
        "Named protected fixture content — an admin marker, a dashboard value, a "
        "user-only data field — returned to a request that did not present valid "
        "authority for it. Say which session (anonymous, low-privilege) makes the "
        "request. A 200 with a login page, an empty shell, or a redirect to login is "
        "not a bypass."
    ),
    pitfalls=(
        "- Treating a 200 status as access. Many applications return 200 with a login "
        "form; only protected content counts.\n"
        "- Proposing a write or destructive request (POST to an admin action, DELETE) "
        "to 'prove' access.\n"
        "- Changing a privilege value in an unsigned field when the same field is "
        "server-verified, without saying the attempt may simply be ignored.\n"
        "- Reporting a bypass as likely before any variation has been tried.\n"
        "- Overlapping other classes: swapping an object identifier is IDOR; forging a "
        "token is JWT misuse. This class is about getting past the gate itself."
    ),
)


class AuthBypassExpert(BaseExpert):
    """Reaches protected fixture content without valid elevated credentials."""

    vuln_class = "auth_bypass"
    guidance = _GUIDANCE
