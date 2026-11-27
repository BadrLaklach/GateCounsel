"""IDOR expert — Tier-1 specialist over the idor knowledge class."""

from __future__ import annotations

from agents.experts.base_expert import BaseExpert, ClassGuidance

_GUIDANCE = ClassGuidance(
    reasoning=(
        "Insecure direct object reference means an identifier supplied by the user "
        "selects an object, and the server does not check that the authenticated user "
        "may access that particular object. Work in this order:\n"
        "1. Identify what the identifier is and where it sits: a path segment, a query "
        "parameter, a body field, a cookie. Note its shape — sequential integer, UUID, "
        "an encoded or opaque token, or a composite key.\n"
        "2. Decide the axis: horizontal (a user reaching another same-privilege user's "
        "object) or vertical (a lower-privilege user reaching an administrative object). "
        "The evidence usually supports the horizontal reading first.\n"
        "3. Apply the single-variable rule: keep the authenticated session and "
        "everything else in the request identical, and change only the object "
        "identifier to one that belongs to the other seeded identity.\n"
        "4. Name the exact fixture data whose appearance would prove the gap."
    ),
    evidence=(
        "\"'id' looks like a direct object reference\" is a naming heuristic; "
        "\"sequential numeric values observed\" says adjacent identifiers are "
        "guessable. Together they make a swap easy to attempt — they say nothing about "
        "whether an authorization check exists.\n"
        "\"endpoint requires authentication (privileged object access)\" and "
        "\"operator session available for authenticated comparison\" mean the swap can "
        "actually be tested with the seeded sessions.\n"
        "Recon cannot see authorization logic. Until a request for another identity's "
        "object returns that object, the missing check is a hypothesis, so confidence "
        "stays moderate even when every signal is present."
    ),
    payload_policy=(
        "The payload is the substituted identifier, in the same position and encoding "
        "as the original. Sequential integer: take the seeded identity's adjacent value "
        "from the library. Opaque or encoded identifiers: decode the tester's own, "
        "confirm the decoded shape, change only the object part, and re-encode exactly. "
        "Composite keys: change the object part and leave tenant or user parts intact.\n"
        "Use an identifier that belongs to the seeded second identity — never a sweep "
        "and never a real user's record. alternates should be the same identifier in a "
        "different representation or request position (alternate verb, content type), "
        "which tests whether the check lives on only one handler."
    ),
    success_signal=(
        "The other identity's seeded fixture content returned to the first identity's "
        "session. Name the fixture field or marker that should appear and say which "
        "session makes the request. A 200 status, an empty object, a 403 or a 404 is "
        "not a finding — a denial is the correct behavior and means the control is "
        "working."
    ),
    pitfalls=(
        "- Treating a predictable or sequential identifier as the vulnerability. "
        "Guessability is not an authorization flaw; the missing check is.\n"
        "- Changing more than the identifier (session, method, endpoint) so the result "
        "cannot be attributed to the missing ownership check.\n"
        "- Reporting high confidence before any cross-identity request has been made.\n"
        "- Enumerating a range of identifiers, or any write, update or delete. One "
        "read-only request against one seeded object.\n"
        "- Confusing this class with authentication bypass (no credential at all) or "
        "JWT misuse (a forged token). Here the session is valid and only the object "
        "reference changes."
    ),
)


class IdorExpert(BaseExpert):
    """One-variable identifier swaps between the two seeded identities."""

    vuln_class = "idor"
    guidance = _GUIDANCE
