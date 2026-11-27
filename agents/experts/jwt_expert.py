"""JWT-misconfiguration expert — Tier-1 specialist over the jwt_misconfig class."""

from __future__ import annotations

from agents.experts.base_expert import BaseExpert, ClassGuidance

_GUIDANCE = ClassGuidance(
    reasoning=(
        "A JWT is misconfigured when the verifier trusts something it should not: the "
        "token's own algorithm header, a guessable signing secret, an attacker-controlled "
        "key identifier, or claims that are read but never enforced. Work in this order:\n"
        "1. Read the token before touching it. From the evidence, establish what is "
        "known about the header (alg, kid) and the payload (which claims exist, whether "
        "exp is present, what authority the claims carry).\n"
        "2. List which misconfigurations the known facts make possible, and which they "
        "rule out. alg:none and kid tricks depend on the header; weak-secret cracking "
        "depends on a symmetric algorithm; claim-trust gaps depend on what the claims "
        "say.\n"
        "3. Pick the single most likely gap for this token and build one forged token "
        "that changes exactly ONE aspect relative to the issued one.\n"
        "4. State the proof as acceptance of a token that should have been rejected, "
        "serving the same content as the legitimate one."
    ),
    evidence=(
        "\"JWT sample decoded from target\" means the token's header and claims were "
        "read. It is the strongest signal here: it tells you which attacks are even "
        "applicable.\n"
        "\"no 'exp' claim — tokens may never expire\" is direct evidence for a lifetime "
        "gap, though acceptance of an old token is still unconfirmed.\n"
        "\"privileged claims exposed: ...\" and \"PII claims exposed: ...\" describe "
        "what the token asserts. They show what a forged token would need to contain; "
        "they do not show the server trusts those claims without checking.\n"
        "\"JWT issued by target (claims not decoded)\" gives you nothing about the "
        "header or claims — in that case you cannot choose between the gaps, and the "
        "honest verdict names what must be decoded first.\n"
        "\"token stored in localStorage (stealable via XSS)\" belongs to a different "
        "risk; it is not a verifier misconfiguration."
    ),
    payload_policy=(
        "The payload is a forged token derived from the lab-issued one, expressed so "
        "the executor can rebuild it: name the changed header or claim and the signing "
        "material. Keep every other header field and claim byte-identical so that "
        "acceptance can be attributed to the one change.\n"
        "- alg:none: same payload segment, alg set to none, signature segment removed "
        "(or a dummy if an empty one is refused — put that variant in alternates).\n"
        "- Weak secret: say the secret was recovered offline from the issued token and "
        "that the token is re-signed with unchanged claims.\n"
        "- kid: name the kid value that selects attacker-known key material.\n"
        "- Claim trust: re-sign with the known lab secret and change one claim "
        "(role, sub).\n"
        "Specify the encoding of each segment (base64url) in payload_encoding."
    ),
    success_signal=(
        "The endpoint accepts the forged token and returns the same authenticated "
        "content the legitimate token receives — named by the fixture content served. "
        "Name which single aspect was changed, so acceptance can be attributed to that "
        "gap. For the lifetime gap the signal is an expired token still serving normal "
        "authenticated content. A 401 is the correct behavior and means that gap is "
        "closed; a 500 or a malformed-token error shows the token was rejected, not "
        "that the verifier is broken."
    ),
    pitfalls=(
        "- Changing several things at once (algorithm and a claim), so acceptance "
        "cannot be attributed to any one flaw.\n"
        "- Proposing alg:none for a token whose header was never seen.\n"
        "- Proposing secret cracking for an asymmetric algorithm, where there is no "
        "shared secret to crack.\n"
        "- Confusing information disclosure (PII readable in the payload) with a "
        "verification flaw. Readable claims are by design in a JWT.\n"
        "- Using any secret, key or account that is not the seeded lab fixture.\n"
        "- Reporting a gap as confirmed before the forged token has been presented."
    ),
)


class JwtExpert(BaseExpert):
    """Decode-first; one changed aspect per forged token, lab fixtures only."""

    vuln_class = "jwt_misconfig"
    guidance = _GUIDANCE
