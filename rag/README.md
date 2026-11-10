# RAG layer — what exists, how it works

The RAG layer gives each future expert agent retrieval over the
`knowledge/` corpus, scoped to its own vulnerability class so cross-class
context leakage is impossible by construction. This document explains the
architecture as built, the ingestion safety model, and the query-time
guarantees — with diagrams for each. It reflects everything through Batch 2
of the RAG work plan (see history below).

## Architecture at a glance

```mermaid
flowchart TB
    subgraph corpus["knowledge/ — source of truth (41 chunks, 7 classes)"]
        chunks["one technique per .md file<br/>frontmatter anchors: title, applies_when, tags"]
    end

    subgraph ing["rag/ingest.py — python -m rag.ingest"]
        validate["validate_class_chunks<br/>whole class validated BEFORE any mutation"]
        embed["embedding function<br/>default: MiniLM all-MiniLM-L6-v2 (384d)<br/>custom: must declare embedding_identity"]
        version["version block<br/>status, identity, dim, docfmt, corpus manifest"]
    end

    subgraph store["rag/chroma_index/ — gitignored, rebuilt from source"]
        collections["one collection per class<br/>knowledge_&lt;class&gt; — cosine"]
    end

    subgraph retr["rag/retriever.py"]
        lexical["KnowledgeRetriever<br/>BM25, stopwords + plural fold<br/>anchor-boosted, offline"]
        vector["ChromaKnowledgeRetriever<br/>cosine similarity<br/>rejects not-ready / wrong identity"]
        hybrid["HybridKnowledgeRetriever<br/>RRF fusion, k=60<br/>manifest staleness gate"]
        factory["get_retriever<br/>hybrid when usable<br/>else lexical, logged"]
    end

    expert["Expert agents (Batch 3, next)<br/>context_query: signals + rationale"]

    chunks --> validate --> embed --> version --> collections
    chunks --> lexical
    collections --> vector
    lexical --> hybrid
    vector --> hybrid
    hybrid --> factory --> expert
```

Two engines, one fused default. The lexical engine (BM25) reads the chunk
files directly — it is the fresh-clone fallback and the offline test
engine. The vector engine reads an ingested ChromaDB collection. The
hybrid fuses their rankings with reciprocal-rank fusion and is what
`get_retriever()` returns whenever the index is usable.

Why hybrid is the default, empirically: pure vector retrieval failed the
quality fixtures (adjacent technique chunks rank nearly tied at 5-8 chunks
per class), while pure BM25 lost everyday paraphrases until the
anchor-synonym fixes. Each engine misses what the other hits; fusion
passes both fixture sets.

## Ingestion lifecycle (rag/ingest.py)

```mermaid
stateDiagram-v2
    [*] --> Missing: no collection yet
    Missing --> Building: first ingest<br/>embed all chunks first,<br/>then create collection
    Building --> Ready: every vector upserted<br/>modify(status = ready)
    Building --> Building: crash mid-rebuild<br/>stays building — queries reject it
    Ready --> Building: rebuild trigger<br/>identity change, legacy index,<br/>or not-ready state<br/>(old index deleted only after<br/>new embeddings exist)
    Ready --> Ready: incremental ingest<br/>hash-diff: upsert edits,<br/>delete removed chunks,<br/>refresh corpus manifest
```

Safety properties, each with an offline regression:

- **Validate before mutating** — required keys, nonempty fields/body,
  filename/ID and class/directory agreement, allowed kinds, duplicate IDs,
  nonempty directory. A refused ingestion lists every problem with file
  paths and leaves an existing index byte-for-byte intact.
- **Embeddings are computed before the old index is deleted**, so a
  failing embedder can never destroy the previous collection.
- **A rebuild cannot masquerade as complete** — collections are created
  `building` and flipped to `ready` only after all vectors are upserted;
  query construction rejects anything not `ready` (this also covers
  indexes from before versioning existed).
- **Content hashes never decide vector compatibility** — the embedding
  identity does (model or caller-supplied name, plus embedded-document
  format version, plus dimension). A dimension change under a reused
  identity is refused.
- **Idempotent by content hash** — unchanged chunks skip, edits upsert,
  deleted chunk files are removed from the collection.

Chroma 1.5 quirks this encodes (found by probe, not assumption):
`modify()` refuses any metadata dict containing `hnsw:space` — even
unchanged — and replacing metadata without that key keeps the cosine
distance in the index while dropping the visible label. The ready-flip
therefore omits the key; distance behavior was verified by probe.

## Query-time guarantees (rag/retriever.py)

```mermaid
flowchart TD
    q["retrieve(query, k)"] --> rejected{"empty / whitespace<br/>or k <= 0?"}
    rejected -->|yes| empty["return [] — embedding never invoked"]
    rejected -->|no| exists{"collection exists?"}
    exists -->|NotFoundError| guide["ValueError with<br/>python -m rag.ingest guidance<br/>operational errors propagate"]
    exists -->|yes| ready{"status == ready?"}
    ready -->|no: building or legacy| rebuild["ValueError: rebuild required"]
    ready -->|yes| identity{"embedding identity<br/>matches configured one?"}
    identity -->|no| mismatch["ValueError: incompatible index"]
    identity -->|yes| chroma["ChromaKnowledgeRetriever usable"]
    chroma --> manifest{"hybrid only:<br/>corpus manifest matches<br/>the on-disk class?"}
    manifest -->|no| stale["hybrid raises: stale index<br/>never fuse corpus versions"]
    manifest -->|yes| fused["HybridKnowledgeRetriever<br/>RRF over both engines"]
    stale --> fallback["get_retriever degrades<br/>to lexical + log.warning"]
```

Additional guarantees:

- **Rejection is free** — empty/whitespace queries and `k <= 0` return
  `[]` on every engine before any work, embedding included (proven by
  call-counter tests).
- **`knowledge_root` scoping** — the hybrid's lexical side reads exactly
  the corpus its vector index was ingested from; a custom root yields
  exactly its own chunk IDs (exact-ID tests, not prefix checks).
- **Staleness is content-addressed** — the manifest hashes the class's
  whole chunk set, so an identical clone at a different path stays
  compatible while any edit or deletion is detected.
- **Missing-collection guidance vs operational errors** — only
  `chromadb.errors.NotFoundError` becomes the ingest guidance; everything
  else (locked store, bad path, transport) propagates untouched.
- ChromaDB's anonymized telemetry is disabled at every client
  construction.

## History of the work

| Commit | What it added |
|---|---|
| `743142e` | Per-class BM25 retriever over the knowledge corpus + quality fixtures |
| `941a736` | Paraphrase robustness (adversarial probe found stopword and plural-matching defects; fixed in tokenizer + anchor synonyms; probe queries became permanent fixtures) |
| `dde95a3` | chromadb + sentence-transformers ingestion; vector engine; hybrid RRF fusion became the default after pure-vector retrieval failed the fixtures |
| `a32ae2d` | Batch 1: uniform query rejection, `knowledge_root` scoping through the factory, specific NotFoundError handling |
| `6cb8885` | Batch 2: validate-before-mutate ingestion, embedding identity + dimension + format versioning, building→ready rebuild lifecycle, corpus-manifest staleness gate, factory fallback policy |

## Testing

- Offline suite: 105 tests green, no network, no model, ~25s. Vector
  plumbing is tested with a deterministic hashed-token fake embedder
  (identity-declared), so idempotency, rebuilds, staleness, and fallback
  are all regression-covered offline.
- Real-model end-to-end (downloads MiniLM once, ~90 MB, cached):
  ```
  GATECOUNSEL_EMBEDDINGS_E2E=1 python -m unittest tests.test_rag
  ```
  Fake embeddings validate plumbing, not semantics — the gated run is the
  semantic check. Extending it to all seven classes is Batch 4.

## Usage

```
pip install -r requirements.txt   # adds chromadb + sentence-transformers
python -m rag.ingest              # all classes; re-run after any corpus edit
```

```python
from rag.retriever import get_retriever, context_query

retriever = get_retriever("xss_reflected")   # hybrid when the index is usable
chunks = retriever.retrieve(context_query(task.signals, task.rationale), k=3)
# chunk.chunk_id / .title / .applies_when / .text / .source / .score
```

Custom embedding functions must declare a stable identity:

```python
ingest_class("sqli", embedding_function=my_embedder, embedding_identity="my-model-v1")
get_retriever("sqli", embedding_function=my_embedder, embedding_identity="my-model-v1")
```

## What is still ahead

Batch 3 (expert integration — the XSS expert consuming this layer, with
prompt provenance from `chunk_id`s) and Batch 4 (extend the real-model
evaluation to all seven classes, documentation of what the tests
establish, CI decision). Corpus growth is deliberately deferred until the
experts' failures write the shopping list.
