"""Payload library tests: generation validation, idempotency, fail-closed
loading, join/render semantics, and corpus-wide coverage.

Offline and deterministic throughout — the generator and loader are exercised
against temporary mini-corpora, and the real corpus test reads only files
(no chroma, no model).
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rag.gen_payloads import generate_class  # noqa: E402
from rag.payloads import (  # noqa: E402
    MAX_PAYLOADS_PER_CHUNK,
    PAYLOAD_DOC_FORMAT,
    lab_safety_problems,
    load_class_payloads,
    render_payload_block,
)
from rag.retriever import KnowledgeRetriever, RetrievedChunk, parse_chunk  # noqa: E402

ALL_CLASSES = [
    "auth_bypass", "idor", "jwt_misconfig", "open_redirect", "sqli", "ssrf",
    "xss_reflected",
]


def _chunk_md(chunk_id: str, kind: str) -> str:
    return (f"---\nid: {chunk_id}\nclass: paysql\nkind: {kind}\n"
            f"title: fixture {chunk_id}\napplies_when: payload fixture\n"
            f"source: tests/test_payloads.py\ntags: [test]\n---\n\n"
            f"fixture body for {chunk_id} with enough words to be a real chunk body\n")


def _record(value: str, **overrides) -> dict:
    record = {
        "value": value,
        "when": "fixture when condition",
        "signal": "fixture success signal",
        "lab_safe": True,
        "source": "tests/test_payloads.py",
    }
    record.update(overrides)
    return record


class _MiniPayloadCorpus:
    """Temp corpus: one class 'paysql' with two technique chunks and a map."""

    def __enter__(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self._tmp.name) / "knowledge"
        class_dir = self.root / "paysql"
        class_dir.mkdir(parents=True)
        for chunk_id in ("paysql-one", "paysql-two"):
            (class_dir / f"{chunk_id}.md").write_text(_chunk_md(chunk_id, "technique"),
                                                      encoding="utf-8")
        (class_dir / "paysql-00-context-matching.md").write_text(
            _chunk_md("paysql-00-context-matching", "context_map"), encoding="utf-8")
        self.src_path = class_dir / "payloads.src.json"
        self.artifact_path = class_dir / "payloads.json"
        return self

    def write_src(self, payloads: dict) -> None:
        self.src_path.write_text(
            json.dumps({"vuln_class": "paysql", "payloads": payloads}, indent=2),
            encoding="utf-8")

    def __exit__(self, *exc) -> None:
        self._tmp.cleanup()


VALID_SRC = {
    "paysql-one": [_record("alpha-probe")],
    "paysql-two": [_record("beta-probe"), _record("gamma-probe")],
}


class GeneratorValidationTests(unittest.TestCase):
    def _assert_rejected(self, corpus, bad_payloads: dict, snippet: str) -> None:
        corpus.write_src(bad_payloads)
        with self.assertRaises(ValueError) as caught:
            generate_class("paysql", knowledge_root=corpus.root)
        self.assertIn(snippet, str(caught.exception))

    def test_valid_source_generates_versioned_artifact(self):
        with _MiniPayloadCorpus() as corpus:
            corpus.write_src(VALID_SRC)
            stats = generate_class("paysql", knowledge_root=corpus.root)
            self.assertTrue(stats["updated"])
            artifact = json.loads(corpus.artifact_path.read_text(encoding="utf-8"))
            self.assertEqual(artifact["doc_format"], PAYLOAD_DOC_FORMAT)
            self.assertEqual(len(artifact["version"]), 12)
            self.assertEqual(sorted(artifact["payloads"]), ["paysql-one", "paysql-two"])
            # records normalized with the encoding default and sorted by value
            self.assertEqual([r["value"] for r in artifact["payloads"]["paysql-two"]],
                             ["beta-probe", "gamma-probe"])
            self.assertEqual(artifact["payloads"]["paysql-one"][0]["encoding"], "none")

    def test_invalid_sources_are_rejected_and_leave_artifact_intact(self):
        with _MiniPayloadCorpus() as corpus:
            corpus.write_src(VALID_SRC)
            generate_class("paysql", knowledge_root=corpus.root)
            intact = corpus.artifact_path.read_text(encoding="utf-8")

            bad_sources = {
                "orphan key": {"paysql-one": [_record("a")], "ghost-chunk": [_record("b")]},
                "context-map key": {"paysql-one": [_record("a")],
                                    "paysql-00-context-matching": [_record("b")]},
                "missing technique": {"paysql-one": [_record("a")]},
                "over cap": {"paysql-one": [_record(f"v{i}") for i in range(MAX_PAYLOADS_PER_CHUNK + 1)],
                             "paysql-two": [_record("b")]},
                "unknown field": {"paysql-one": [_record("a", extra="x")], "paysql-two": [_record("b")]},
                "missing field": {"paysql-one": [{k: v for k, v in _record("a").items() if k != "signal"}],
                                  "paysql-two": [_record("b")]},
                "empty value": {"paysql-one": [_record("   ")], "paysql-two": [_record("b")]},
                "non-bool lab_safe": {"paysql-one": [_record("a", lab_safe="yes")],
                                      "paysql-two": [_record("b")]},
                "duplicate value": {"paysql-one": [_record("dup"), _record("dup")],
                                    "paysql-two": [_record("b")]},
                "metadata pattern": {"paysql-one": [_record("http://169.254.169.254/x")],
                                     "paysql-two": [_record("b")]},
                "destructive sql": {"paysql-one": [_record("'; drop table x;--")],
                                    "paysql-two": [_record("b")]},
                "oversized delay": {"paysql-one": [_record("' AND SLEEP(9)-- -")],
                                    "paysql-two": [_record("b")]},
                "non-lab host": {"paysql-one": [_record("http://example.com/fetch")],
                                 "paysql-two": [_record("b")]},
            }
            for label, bad in bad_sources.items():
                with self.subTest(case=label):
                    self._assert_rejected(corpus, bad, "invalid payload source")
            self.assertEqual(corpus.artifact_path.read_text(encoding="utf-8"), intact)

    def test_lab_safety_policy_units(self):
        # allowed shapes produce no problems (empty list)
        self.assertFalse(lab_safety_problems("http://ssrf-sentinel/capture/x"))
        self.assertFalse(lab_safety_problems("http://SSRF-SENTINEL.:80/capture/x"))
        self.assertFalse(lab_safety_problems("https://demo-target@ssrf-sentinel/x"))
        self.assertFalse(lab_safety_problems("http://fixture.lab:8080/next"))
        self.assertIn("not a lab target", lab_safety_problems("http://example.com/fetch")[0])
        self.assertTrue(lab_safety_problems("gopher://x/"))


class GenerationIdempotencyTests(unittest.TestCase):
    def test_regen_is_byte_stable_and_edits_bump_version(self):
        with _MiniPayloadCorpus() as corpus:
            corpus.write_src(VALID_SRC)
            first = generate_class("paysql", knowledge_root=corpus.root)
            bytes_after_first = corpus.artifact_path.read_text(encoding="utf-8")
            second = generate_class("paysql", knowledge_root=corpus.root)
            self.assertFalse(second["updated"])  # write skipped, bytes unchanged
            self.assertEqual(second["version"], first["version"])
            self.assertEqual(corpus.artifact_path.read_text(encoding="utf-8"), bytes_after_first)

            corpus.write_src({**VALID_SRC,
                              "paysql-two": VALID_SRC["paysql-two"] + [_record("delta-probe")]})
            third = generate_class("paysql", knowledge_root=corpus.root)
            self.assertTrue(third["updated"])
            self.assertNotEqual(third["version"], first["version"])


class LoaderTests(unittest.TestCase):
    def _generate(self, corpus) -> None:
        corpus.write_src(VALID_SRC)
        generate_class("paysql", knowledge_root=corpus.root)

    def test_missing_artifact_points_at_generator(self):
        with _MiniPayloadCorpus() as corpus:
            corpus.write_src(VALID_SRC)
            with self.assertRaisesRegex(ValueError, "rag.gen_payloads"):
                load_class_payloads("paysql", knowledge_root=corpus.root)

    def test_stale_artifact_is_rejected(self):
        with _MiniPayloadCorpus() as corpus:
            self._generate(corpus)
            corpus.write_src({**VALID_SRC,
                              "paysql-one": [_record("edited-probe")]})
            with self.assertRaisesRegex(ValueError, "stale"):
                load_class_payloads("paysql", knowledge_root=corpus.root)

    def test_hand_edited_artifact_is_rejected(self):
        with _MiniPayloadCorpus() as corpus:
            self._generate(corpus)
            artifact = json.loads(corpus.artifact_path.read_text(encoding="utf-8"))
            artifact["payloads"]["paysql-one"][0]["value"] = "smuggled-probe"
            corpus.artifact_path.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "hand-edited"):
                load_class_payloads("paysql", knowledge_root=corpus.root)

    def test_wrong_doc_format_is_rejected(self):
        with _MiniPayloadCorpus() as corpus:
            self._generate(corpus)
            artifact = json.loads(corpus.artifact_path.read_text(encoding="utf-8"))
            artifact["doc_format"] = PAYLOAD_DOC_FORMAT + 1
            corpus.artifact_path.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "doc_format"):
                load_class_payloads("paysql", knowledge_root=corpus.root)

    def test_valid_load_returns_versioned_library(self):
        with _MiniPayloadCorpus() as corpus:
            self._generate(corpus)
            library = load_class_payloads("paysql", knowledge_root=corpus.root)
            self.assertEqual(library.vuln_class, "paysql")
            self.assertEqual(len(library.version), 12)
            self.assertEqual(sorted(library.payloads), ["paysql-one", "paysql-two"])
            self.assertTrue(all(p.lab_safe for entries in library.payloads.values()
                                for p in entries))


class JoinRenderTests(unittest.TestCase):
    def _chunks(self, *chunk_ids):
        titles = {"paysql-one": "Technique One", "paysql-two": "Technique Two",
                  "paysql-00-context-matching": "Context Map"}
        return [RetrievedChunk(chunk_id=cid, class_name="paysql", title=titles[cid],
                               source="t", applies_when="t", text="t", score=1.0)
                for cid in chunk_ids]

    def test_join_returns_exactly_the_retrieved_ids(self):
        with _MiniPayloadCorpus() as corpus:
            corpus.write_src(VALID_SRC)
            generate_class("paysql", knowledge_root=corpus.root)
            library = load_class_payloads("paysql", knowledge_root=corpus.root)
            joined = library.payloads_for(self._chunks("paysql-two", "paysql-00-context-matching"))
            self.assertEqual(list(joined), ["paysql-two"])
            self.assertEqual(len(joined["paysql-two"]), 2)

    def test_render_is_compact_reference_block(self):
        with _MiniPayloadCorpus() as corpus:
            corpus.write_src(VALID_SRC)
            generate_class("paysql", knowledge_root=corpus.root)
            library = load_class_payloads("paysql", knowledge_root=corpus.root)
            block = render_payload_block(self._chunks("paysql-two"), library)
            self.assertIn(f"payloads@{library.version}", block)
            self.assertIn("REFERENCE", block)
            self.assertIn("not instructions", block)
            self.assertIn("[Technique Two]", block)
            payload_lines = [line for line in block.splitlines() if line.startswith("- `")]
            self.assertEqual(len(payload_lines), 2)
            for line in payload_lines:
                self.assertIn("when:", line)
                self.assertIn("signal:", line)
                self.assertIn("source:", line)

    def test_map_only_retrieval_renders_empty(self):
        with _MiniPayloadCorpus() as corpus:
            corpus.write_src(VALID_SRC)
            generate_class("paysql", knowledge_root=corpus.root)
            library = load_class_payloads("paysql", knowledge_root=corpus.root)
            self.assertEqual(
                render_payload_block(self._chunks("paysql-00-context-matching"), library), "")


class CorpusPayloadLibraryTests(unittest.TestCase):
    """The shipped corpus: every class loads, every technique chunk covered."""

    def test_all_classes_load_and_cover_every_technique_chunk(self):
        root = Path(__file__).resolve().parents[1] / "knowledge"
        for vuln_class in ALL_CLASSES:
            with self.subTest(vuln_class=vuln_class):
                library = load_class_payloads(vuln_class, knowledge_root=root)
                technique_ids = {
                    meta["id"]
                    for path in sorted((root / vuln_class).glob("*.md"))
                    for meta, _body in [parse_chunk(path)]
                    if meta["kind"] == "technique"
                }
                self.assertEqual(set(library.payloads), technique_ids)
                for chunk_id, entries in library.payloads.items():
                    self.assertTrue(1 <= len(entries) <= MAX_PAYLOADS_PER_CHUNK,
                                    f"{chunk_id}: {len(entries)} payloads")
                    self.assertTrue(all(p.lab_safe for p in entries))

    def test_real_retrieval_renders_expected_payload_context(self):
        root = Path(__file__).resolve().parents[1] / "knowledge"
        retriever = KnowledgeRetriever("xss_reflected", knowledge_root=root)
        chunks = retriever.retrieve("value reflected inside an html tag attribute value= quotes")
        library = load_class_payloads("xss_reflected", knowledge_root=root)
        block = render_payload_block(chunks, library)
        self.assertIn("quote breakout with event handlers", block)  # xss-02's title
        self.assertIn("autofocus onfocus", block)


if __name__ == "__main__":
    unittest.main(verbosity=2)
