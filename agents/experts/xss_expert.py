"""Reflected-XSS expert — the template specialist (expert spec §2: build first)."""

from __future__ import annotations

from agents.experts.base_expert import BaseExpert, ClassGuidance

_GUIDANCE = ClassGuidance(
    reasoning=(
        "Reflected XSS means a value the tester controls is echoed into a response "
        "and the browser interprets it as executable content. Exploitability is decided "
        "almost entirely by WHERE the value lands (the rendering context) and WHICH "
        "characters survive (the output encoding) — not by the payload itself. Work in "
        "this order:\n"
        "1. Locate the reflection: is the value in HTML text between tags, inside a "
        "tag attribute (and is that attribute quoted with \" or '), inside a JavaScript "
        "string in a script block, inside a template literal, in a URL-typed attribute "
        "(href/src/action/form action), or only moved into the DOM by client-side code?\n"
        "2. Determine the encoding: do < > \" ' & survive verbatim, get entity-encoded "
        "(&lt; &quot;), get backslash-escaped (\\\"), or get stripped?\n"
        "3. Choose the payload family that matches that exact context, then adapt one "
        "library entry to the parameter.\n"
        "4. Name the proof: a unique, harmless marker that the headless browser can "
        "observe. Each distinct context is a distinct verdict — do not reuse a payload "
        "across contexts."
    ),
    evidence=(
        "Recon signals for this class are coarse. 'value echoed in response body' and "
        "'param reflected=true' prove only that a canary came back — they do not say "
        "where it landed or what survived. Treat them as 'a candidate exists', not as "
        "'XSS is likely'.\n"
        "- 'reflection=raw' means the probe's angle brackets and quote characters came "
        "back intact: raw-HTML and attribute breakouts are plausible.\n"
        "- 'reflection=encoded' means special characters were escaped or dropped: the "
        "plain payload families will fail, and the question becomes which decoding "
        "happens before rendering.\n"
        "- Signals naming the location ('inside value=\"...\" attribute', 'inside "
        "inline script', 'template literal') are strong; signals that only say "
        "'reflected' are weak. If the context is not stated anywhere in the evidence, "
        "it is unknown — do not fill it in by assumption."
    ),
    payload_policy=(
        "Start from the payload-library entry whose 'when' condition matches the context "
        "and encoding you identified. Typical matches: raw HTML text with < > intact -> "
        "a new executable element (script / img-onerror / svg-onload). Inside a "
        "double-quoted attribute -> close the quote and add an auto-firing event handler "
        "(autofocus + onfocus is preferred over onmouseover because it needs no "
        "interaction). Inside a single- or double-quoted JS string -> terminate the "
        "string and comment out the remainder. Inside a template literal -> ${...} "
        "interpolation. URL-typed attribute -> javascript: scheme. If quotes are "
        "backslash-escaped, close the script element instead of fighting the escaping.\n"
        "Adapt only what the parameter requires (its position, quoting). Do not stack "
        "encodings on a first attempt: encoding tricks are the response to an observed "
        "defense, not an opening move. alternates should be the next family for the "
        "same context, not random variations."
    ),
    success_signal=(
        "A unique marker set by the payload and observable in the headless browser: a "
        "named function running, a DOM node or attribute appearing, or a specific "
        "global being written. State what the verifier must do — load the URL, click "
        "the link, hover the element — because payloads that need an interaction will "
        "not fire on their own. A canary merely reappearing in the page is NOT proof. "
        "Markers never read cookies, tokens or page data and never make network requests."
    ),
    pitfalls=(
        "- Guessing a context the evidence never gave. If the rendering location is "
        "unknown, propose a harmless marker probe to discover it, or give the most "
        "likely option at low confidence.\n"
        "- Reporting high confidence from 'reflected' alone. Reflection is necessary "
        "and nowhere near sufficient.\n"
        "- Using a payload family from a different context (an event handler for "
        "raw-HTML reflection, tag injection for a JS string).\n"
        "- Choosing onmouseover when an auto-firing handler would work, or forgetting "
        "to say that the verifier must trigger it.\n"
        "- Treating a 200 response or the unencoded canary in the HTML source as "
        "execution. Only a browser-observable marker counts."
    ),
)


class XssExpert(BaseExpert):
    """Reasons about reflected values by rendering context first."""

    vuln_class = "xss_reflected"
    guidance = _GUIDANCE
