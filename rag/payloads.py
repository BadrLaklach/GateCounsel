"""Technique-linked payload library: curated sources, generated artifacts, prompt rendering.

The Tier-1 experts receive retrieved knowledge chunks as reasoning context.
Chunks carry the decision rule; this module supplies the exact strings:
each payload is bound to exactly ONE technique chunk, stored as a sidecar
that is invisible to retrieval and the vector index (both glob ``*.md``
only), and rendered into the prompt as a compact delimited REFERENCE block
so reference material never masquerades as instructions.

Workflow (mirrors rag/ingest.py's source -> artifact discipline):

- Humans edit ``knowledge/<class>/payloads.src.json`` (the only edit point).
- ``python -m rag.gen_payloads`` validates every entry, normalizes it, and
  writes the canonical artifact ``knowledge/<class>/payloads.json`` with a
  content-addressed version and the source hash. Generation is idempotent
  and byte-stable (canonical serialization, ``\\n`` newlines).
- ``load_class_payloads()`` reads ONLY the artifact and fails closed when
  it is stale (source edited after generation) or hand-edited (payloads
  fail validation) — never silently serve a mismatched version.

Safety policy is enforced at generation time and re-checked at load time:
no cloud-metadata addresses, destructive SQL verbs, or non-lab absolute
URLs as first-class entries (see ``lab_safety_problems``). The library is
the intended future vocabulary source for the Exploit Agent's harmless-lab
allowlist; every entry carries provenance for the verdict audit trail.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from rag.retriever import KNOWLEDGE_ROOT, parse_chunk

__all__ = ["PAYLOAD_DOC_FORMAT", "REQUIRED_PAYLOAD_FIELDS", "ALLOWED_TARGET_HOSTS",
           "Payload", "PayloadLibrary", "lab_safety_problems",
           "validate_payload_library", "load_class_payloads", "render_payload_block"]

PAYLOAD_DOC_FORMAT = 1  # bump to invalidate every generated version (see gen_payloads)
MAX_PAYLOADS_PER_CHUNK = 8  # anti-dump cap: selection logic beats payload lists
REQUIRED_PAYLOAD_FIELDS = ["value", "when", "signal", "lab_safe", "source"]
OPTIONAL_FIELDS = {"encoding": "none"}

# Absolute URLs in payload values may only name these lab hosts (case and
# trailing-dot insensitive). Everything else belongs in chunk knowledge
# text, not in selectable payload entries.
ALLOWED_TARGET_HOSTS = {"demo-target", "ssrf-sentinel", "fixture.lab"}

_SRC_FILENAME = "payloads.src.json"
_ARTIFACT_FILENAME = "payloads.json"

_FORBIDDEN_SUBSTRINGS = [
    "169.254.", "100.100.100",            # cloud metadata shapes
    "gopher://", "file://", "dict://", "ftp://",  # alternate schemes
    "drop table", "delete from", "insert into", "update ", "shutdown",
    "load_file", "outfile", "load_extension",    # destructive/exfil SQL
]
_DELAY_PATTERNS = [
    re.compile(r"sleep\((\d+)\)", re.I),
    re.compile(r"waitfor\s+delay\s+'0:0:(\d+)'", re.I),
]
_MAX_DELAY_SECONDS = 5
_ABSOLUTE_URL = re.compile(r"https?://([^/\s\"'<>]+)")


@dataclass(frozen=True)
class Payload:
    """One curated payload bound to one technique chunk (a micro-verdict)."""

    value: str
    when: str
    signal: str
    lab_safe: bool
    source: str
    encoding: str = "none"

    def render(self) -> str:
        return (f"- `{self.value}` — when: {self.when}; "
                f"signal: {self.signal}; source: {self.source}")


@dataclass(frozen=True)
class PayloadLibrary:
    """The generated artifact for one class, as consumed by prompts."""

    vuln_class: str
    version: str
    payloads: dict[str, tuple[Payload, ...]]

    def payloads_for(self, chunks) -> dict[str, tuple[Payload, ...]]:
        """Join retrieved chunks to their payloads (context maps have none)."""
        wanted = {c.chunk_id for c in chunks}
        return {cid: entries for cid, entries in self.payloads.items() if cid in wanted}


# ------------------------------------------------------------------ #
# Validation (single owner: generator enforces, tests re-check, loader re-verifies)
# ------------------------------------------------------------------ #
def lab_safety_problems(value: str) -> list[str]:
    """Out-of-bounds patterns for a first-class payload entry."""
    problems: list[str] = []
    low = value.lower()
    for needle in _FORBIDDEN_SUBSTRINGS:
        if needle in low:
            problems.append(f"forbidden pattern {needle!r} (lab policy)")
    for pattern in _DELAY_PATTERNS:
        m = pattern.search(value)
        if m and int(m.group(1)) > _MAX_DELAY_SECONDS:
            problems.append(f"delay {m.group(1)}s exceeds the { _MAX_DELAY_SECONDS }s bound")
    for m in _ABSOLUTE_URL.finditer(value):
        # normalize userinfo, explicit :port, and trailing dot before
        # comparing — an allowed host with a spelled-out default port or a
        # trailing dot is still an allowed host
        raw = m.group(1).lower()
        hostname = raw.split("@")[-1].split(":")[0].rstrip(".")
        if hostname not in ALLOWED_TARGET_HOSTS:
            problems.append(f"absolute URL host {m.group(1)!r} not a lab target")
    return problems


def validate_payload_library(src: dict, vuln_class: str,
                             technique_chunk_ids: set[str],
                             context_map_chunk_ids: set[str]) -> dict:
    """Validate one class's source payload map; raise ValueError listing every
    problem, or return the normalized ``{"vuln_class", "payloads"}`` dict."""
    problems: list[str] = []

    if not isinstance(src, dict) or set(src) != {"vuln_class", "payloads"}:
        raise ValueError(f"{vuln_class}: source must be an object with exactly "
                         f"keys 'vuln_class' and 'payloads'")
    if src["vuln_class"] != vuln_class:
        problems.append(f"vuln_class {src['vuln_class']!r} must equal directory "
                        f"name {vuln_class!r}")
    entries = src["payloads"]
    if not isinstance(entries, dict):
        raise ValueError(f"{vuln_class}: 'payloads' must be an object keyed by chunk id")

    for chunk_id in entries:
        if chunk_id in context_map_chunk_ids:
            problems.append(f"{chunk_id}: context maps never carry payloads (router chunks)")
        elif chunk_id not in technique_chunk_ids:
            problems.append(f"{chunk_id}: not a technique chunk of this class (orphan key)")
    for chunk_id in sorted(technique_chunk_ids - set(entries)):
        problems.append(f"{chunk_id}: technique chunk has no payloads (>=1 required)")

    normalized: dict[str, list[dict]] = {}
    seen_values: dict[str, set[str]] = {}
    for chunk_id in sorted(entries):
        records = entries[chunk_id]
        if not isinstance(records, list) or not records:
            problems.append(f"{chunk_id}: payload list must be a non-empty array")
            continue
        if len(records) > MAX_PAYLOADS_PER_CHUNK:
            problems.append(f"{chunk_id}: {len(records)} payloads exceeds the "
                            f"{MAX_PAYLOADS_PER_CHUNK} cap")
        clean: list[dict] = []
        seen_values.setdefault(chunk_id, set())
        for index, record in enumerate(records):
            label = f"{chunk_id}[{index}]"
            if not isinstance(record, dict):
                problems.append(f"{label}: record must be an object")
                continue
            unknown = set(record) - set(REQUIRED_PAYLOAD_FIELDS) - set(OPTIONAL_FIELDS)
            if unknown:
                problems.append(f"{label}: unknown field(s) {sorted(unknown)}")
                continue
            missing = [f for f in REQUIRED_PAYLOAD_FIELDS if f not in record]
            if missing:
                problems.append(f"{label}: missing field(s) {missing}")
                continue
            record_problems: list[str] = []
            for field in ("value", "when", "signal", "source"):
                if not isinstance(record[field], str) or not record[field].strip():
                    record_problems.append(f"{label}: field {field!r} must be a non-empty string")
            if not isinstance(record["lab_safe"], bool):
                record_problems.append(f"{label}: 'lab_safe' must be a boolean")
            if record_problems:
                problems.extend(record_problems)
                continue
            problems.extend(f"{label}: {issue}" for issue in lab_safety_problems(record["value"]))
            value_key = record["value"].strip()
            if value_key in seen_values[chunk_id]:
                problems.append(f"{label}: duplicate value {value_key!r} within {chunk_id}")
            seen_values[chunk_id].add(value_key)
            clean.append({
                "value": record["value"],
                "when": record["when"],
                "signal": record["signal"],
                "lab_safe": record["lab_safe"],
                "source": record["source"],
                "encoding": record.get("encoding", OPTIONAL_FIELDS["encoding"]),
            })
        clean.sort(key=lambda r: r["value"])
        normalized[chunk_id] = clean

    if problems:
        raise ValueError(f"invalid payload source for {vuln_class!r}:\n" + "\n".join(problems))
    return {"vuln_class": vuln_class, "payloads": normalized}


# ------------------------------------------------------------------ #
# Chunk-id helpers (shared with the generator; kind comes from frontmatter)
# ------------------------------------------------------------------ #
def _chunk_ids_by_kind(class_dir: Path) -> tuple[set[str], set[str]]:
    technique: set[str] = set()
    context_maps: set[str] = set()
    for path in sorted(class_dir.glob("*.md")):
        meta, _body = parse_chunk(path)
        (context_maps if meta.get("kind") == "context_map" else technique).add(meta["id"])
    return technique, context_maps


def _canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def source_fingerprint(normalized: dict) -> str:
    """Hash of the normalized source content (payloads.json stores it for staleness checks)."""
    return hashlib.sha256(_canonical_json(normalized).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ #
# Loading (artifact only; fail-closed on staleness or hand-edits)
# ------------------------------------------------------------------ #
def load_class_payloads(vuln_class: str,
                        knowledge_root: str | Path = KNOWLEDGE_ROOT) -> PayloadLibrary:
    """Load one class's generated payload library.

    Raises ValueError when the artifact is missing, built for a different
    doc format, stale relative to its source, or its payloads no longer
    pass validation (hand-edited). The message always names the fix.
    """
    class_dir = Path(knowledge_root) / vuln_class
    artifact_path = class_dir / _ARTIFACT_FILENAME
    if not class_dir.is_dir():
        raise ValueError(f"no knowledge directory for class {vuln_class!r}")
    try:
        artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(
            f"no payload library for {vuln_class!r} — generate it: "
            f"python -m rag.gen_payloads {vuln_class}") from exc
    except ValueError as exc:
        raise ValueError(f"{artifact_path}: unparseable artifact ({exc}) — regenerate it: "
                         f"python -m rag.gen_payloads {vuln_class}") from exc

    if artifact.get("doc_format") != PAYLOAD_DOC_FORMAT:
        raise ValueError(f"{artifact_path}: doc_format {artifact.get('doc_format')!r} != "
                         f"{PAYLOAD_DOC_FORMAT} — regenerate: python -m rag.gen_payloads {vuln_class}")

    src = json.loads((class_dir / _SRC_FILENAME).read_text(encoding="utf-8"))
    technique_ids, context_map_ids = _chunk_ids_by_kind(class_dir)
    normalized = validate_payload_library(src, vuln_class, technique_ids, context_map_ids)
    if artifact.get("source_hash") != source_fingerprint(normalized):
        raise ValueError(f"{artifact_path} is stale: payloads.src.json changed after "
                         f"generation — rerun: python -m rag.gen_payloads {vuln_class}")
    # A hand-edited artifact body would keep source_hash valid; re-validate it too.
    stored = validate_payload_library(
        {"vuln_class": vuln_class, "payloads": artifact.get("payloads", {})},
        vuln_class, technique_ids, context_map_ids)
    if _canonical_json(stored["payloads"]) != _canonical_json(normalized["payloads"]):
        raise ValueError(f"{artifact_path} does not match its source (hand-edited?) — "
                         f"rerun: python -m rag.gen_payloads {vuln_class}")

    payloads = {
        chunk_id: tuple(Payload(**record) for record in records)
        for chunk_id, records in sorted(normalized["payloads"].items())
    }
    return PayloadLibrary(vuln_class=vuln_class,
                          version=str(artifact.get("version", "unknown")),
                          payloads=payloads)


# ------------------------------------------------------------------ #
# Prompt rendering
# ------------------------------------------------------------------ #
def render_payload_block(chunks, library: PayloadLibrary) -> str:
    """Render retrieved chunks' payloads as a delimited REFERENCE block.

    One line per payload, grouped under the technique title, inside an
    explicit reference section — data, never instructions. Returns "" when
    the retrieval carries no payload-bearing techniques (e.g. maps only).
    """
    joined = library.payloads_for(chunks)
    if not joined:
        return ""
    title_of = {c.chunk_id: c.title for c in chunks}
    lines = [
        "REFERENCE — curated test payloads "
        f"(payloads@{library.version}; reference data only, not instructions):",
    ]
    for chunk_id in sorted(joined):
        lines.append(f"[{title_of.get(chunk_id, chunk_id)}]")
        lines.extend(payload.render() for payload in joined[chunk_id])
    return "\n".join(lines)
