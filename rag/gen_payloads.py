"""Generate knowledge/<class>/payloads.json from the curated source files.

Usage:
    python -m rag.gen_payloads            # all classes
    python -m rag.gen_payloads sqli xss_reflected

Per class: parse the chunk inventory (technique vs context-map ids from
frontmatter), validate the ENTIRE source before writing anything, normalize
(ordering: chunk id, then value; encoding default), and write the canonical
artifact — byte-stable across runs and platforms (canonical serialization
for hashing, utf-8 with '\\n' newlines on disk, so regeneration never
differs spuriously despite the repository's CRLF churn).

Artifact header:
    doc_format   payload-doc format version (bump invalidates all versions)
    version      sha256-12 of the canonical {doc_format, payloads} body
    source_hash  sha256 of the canonical normalized source — load_class_payloads
                 fails closed when the source changes without regeneration.

Idempotent: an unchanged source regenerates byte-identical output (the
write is skipped when the existing artifact already matches).
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from rag.payloads import (
    PAYLOAD_DOC_FORMAT,
    _ARTIFACT_FILENAME,
    _SRC_FILENAME,
    _canonical_json,
    _chunk_ids_by_kind,
    source_fingerprint,
    validate_payload_library,
)
from rag.retriever import KNOWLEDGE_ROOT

__all__ = ["generate_class", "generate_all"]


def generate_class(vuln_class: str, knowledge_root: str | Path = KNOWLEDGE_ROOT) -> dict:
    """Validate and (re)generate one class's payload artifact. Returns stats."""
    class_dir = Path(knowledge_root) / vuln_class
    if not class_dir.is_dir():
        raise ValueError(f"no knowledge directory for class {vuln_class!r}")
    src_path = class_dir / _SRC_FILENAME

    src = json.loads(src_path.read_text(encoding="utf-8"))
    technique_ids, context_map_ids = _chunk_ids_by_kind(class_dir)
    normalized = validate_payload_library(src, vuln_class, technique_ids, context_map_ids)

    body = {"doc_format": PAYLOAD_DOC_FORMAT, "payloads": normalized["payloads"]}
    version = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()[:12]
    artifact = {
        "doc_format": PAYLOAD_DOC_FORMAT,
        "version": version,
        "source_hash": source_fingerprint(normalized),
        "vuln_class": vuln_class,
        "note": "generated - edit payloads.src.json and rerun python -m rag.gen_payloads",
        "payloads": normalized["payloads"],
    }

    artifact_path = class_dir / _ARTIFACT_FILENAME
    rendered = json.dumps(artifact, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    payload_count = sum(len(records) for records in normalized["payloads"].values())
    if artifact_path.exists() and artifact_path.read_text(encoding="utf-8") == rendered:
        return {"class": vuln_class, "chunks": len(normalized["payloads"]),
                "payloads": payload_count, "version": version, "updated": False}

    with artifact_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)
    return {"class": vuln_class, "chunks": len(normalized["payloads"]),
            "payloads": payload_count, "version": version, "updated": True}


def generate_all(knowledge_root: str | Path = KNOWLEDGE_ROOT) -> list[dict]:
    root = Path(knowledge_root)
    classes = sorted(d.name for d in root.iterdir()
                     if d.is_dir() and (d / _SRC_FILENAME).exists())
    if not classes:
        raise ValueError(f"no payload sources found under {root}")
    return [generate_class(name, knowledge_root=root) for name in classes]


def _main(argv: list[str]) -> int:
    classes = argv[1:]
    unknown = [c for c in classes if not (KNOWLEDGE_ROOT / c / _SRC_FILENAME).exists()]
    if unknown:
        print(f"error: no payload source for class(es) {', '.join(unknown)}", file=sys.stderr)
        return 2
    try:
        stats = [generate_class(c) for c in classes] if classes else generate_all()
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    for row in stats:
        state = "updated" if row["updated"] else "unchanged"
        print(f"{row['class']:<15} techniques={row['chunks']:<3} payloads={row['payloads']:<3} "
              f"version={row['version']} ({state})")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
