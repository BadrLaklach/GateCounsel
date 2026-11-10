# GateCounsel Current Implementation: Logical Structure

> **Purpose:** a code-grounded map of what is in the repository now. The standard recon-to-plan path is solid, and the expert-stage RAG substrate (knowledge corpus + retrieval layer) is now implemented. Dashed paths are optional integrations, paths with weaker controls, or stages still planned. This diagram is deliberately separate from the desired MVP map in [Target MVP Architecture](TARGET_MVP_ARCHITECTURE.md).

**Snapshot reviewed:** `dev` at `6cb8885` (10 November 2026).
**Planning references:** [MVP Roadmap](GATECOUNSEL_MVP_ROADMAP.md), [Full Project Roadmap](GATECOUNSEL_FULL_PROJECT_ROADMAP.md), [Detailed Project Description](GateCounsel_Project_Detailed.md). The 13 October static audit was retired; its still-open findings are folded into sections 8–9 below.

## 1. Current-state summary

The repository implements a **recon → plan → (expert substrate)** prototype:

1. **Recon** — crawl a supplied target, produce a typed site map, with three operator-driven auth methods (credentials, session cookie, or none) and hardened error handling.
2. **Planning** — deterministic prioritized plan generation, with optional LLM reranking.
3. **RAG substrate for the expert stage** — a per-class knowledge corpus (`knowledge/`, 41 chunks across all seven planner classes) plus a complete retrieval layer (`rag/`): BM25 lexical engine, ChromaDB vector engine with versioned embedding ingestion, and a hybrid RRF retriever, all quality-gated by tests.

The executable pipeline still stops at `AttackPlan`. The expert agents themselves (the consumers of the RAG layer), exploit executor, evidence verifier, finding/report pipeline, policy gate, full-run manager, and GitHub Actions workflow are not implemented yet; the expert-stage build order is fixed by [`agents/experts/EXPERT_AGENTS_SPEC.md`](../agents/experts/EXPERT_AGENTS_SPEC.md).

**Strategy decision recorded since the last snapshot (November 2026):** the expert approach is **Tier-1 only** — one strong generalist LLM (working decision: GLM flash via the existing OpenAI-compatible client) specialized per class through retrieval and prompting, with the reviewed task→verdict datasets serving as few-shot exemplar pools. Per-class LoRA fine-tuning of small models is deferred behind the RAG baseline: the reviewed corpora (roughly 70–170 examples per class) are too thin to train adapters that would beat retrieval-augmented prompting, and schema drift between the datasets and the (still unfrozen) `ExpertVerdict` contract must be fixed before any fine-tuning track reopens.

## 2. Current logical structure

```mermaid
flowchart LR
    Operator[Operator]
    ReconCLI[run_recon.py]
    PlannerCLI[run_planner.py]

    Operator -->|target URL + credentials / session cookie / scope| ReconCLI
    Operator -->|sitemap.json| PlannerCLI
    ReconCLI --> Agent[ReconAgent]

    subgraph PythonRecon[Recon process]
        Agent --> HTTP[ScopedHttpClient<br/>HTTPX]
        Agent --> Guard[ScopeGuard<br/>host/optional port allow-list]
        HTTP -->|check before request<br/>redirect check + RPS/body bounds| Guard
        Agent -. optional .-> Browser[BrowserCrawler<br/>Playwright]
        Browser -. calls predicate<br/>but does not abort .-> Guard
        Agent -. optional .-> Katana[KatanaCrawler<br/>subprocess]
        Katana -. start/result checks;<br/>not a shared broker .-> Guard
        Agent -. optional remote request .-> GeminiRecon[GeminiReconPlanner]
        GeminiRecon -->|path suggestions| Agent
        Agent --> SiteMap[SiteMap JSON<br/>Pydantic]
    end

    HTTP -->|direct requests| Target[Operator-supplied target]
    Browser -. browser requests can proceed .-> Target
    Katana -. independent crawler traffic .-> Target
    GeminiRecon -->|HTTPS API| Gemini[Google Gemini API]

    SiteMap -->|file| PlannerCLI
    PlannerCLI --> Planner
    subgraph Planning[Planner process]
        Planner --> Rules[RuleEngine<br/>deterministic rules]
        Planner -. optional external API .-> LLM[OpenAI-compatible LLMClient]
        LLM -->|rerank/drop/reword only| Planner
        Rules --> Candidate[PlanTask candidates]
        Candidate --> Plan[AttackPlan JSON<br/>Pydantic]
    end
    LLM -->|default endpoint| Gemini

    subgraph RAGLayer[Retrieval layer — rag/ + knowledge/]
        Corpus[knowledge/ corpus<br/>41 chunks, 7 classes<br/>provenance manifest]
        Ingest[rag/ingest.py<br/>validate → embed → version]
        Lexical[KnowledgeRetriever<br/>BM25]
        Chroma[rag/chroma_index/<br/>per-class collections]
        Hybrid[HybridKnowledgeRetriever<br/>RRF fusion + staleness gate]
    end
    Corpus --> Ingest --> Chroma
    Corpus --> Lexical
    Chroma --> Hybrid
    Lexical --> Hybrid

    Graph[Optional Python LangGraph runner<br/>run_recon_and_plan] -. invokes .-> Agent
    Agent -. returns sitemap state .-> Graph
    Graph -. next node .-> Planner

    Plan -. planned, not implemented .-> Experts[Class specialists]
    Experts -. planned (batch 3 of RAG plan)<br/>retrieval substrate READY .-> Hybrid
    Experts -. planned, not implemented .-> Executor[Controlled executor]
    Executor -. planned, not implemented .-> Verifier[Evidence verifier]
    Verifier -. planned, not implemented .-> Reports[Reports and CI gate]

    subgraph LocalLab[Current local lab and test fixtures]
        Compose[lab/docker-compose.yml<br/>Juice Shop on localhost:3000]
        Mock[tests/mock_app.py<br/>ephemeral local mock server]
        Compose -. operator starts separately .-> Target
        Mock -. tests use as target .-> Agent
        Tests[105 tests across<br/>recon, planner, knowledge, RAG] --> Mock
        Tests -->|calls ReconAgent| Agent
    end
```

### Diagram legend

- **Solid line:** standard implemented code path or data contract.
- **Dotted/dashed line:** optional integration/caller, a path with weaker controls, or a planned stage. Read the label to distinguish them.
- **Target:** `run_recon.py` accepts an operator-supplied target. The code does not restrict it to the Compose host.
- **Guard:** in the current design, the HTTPX path gets a pre-request check; the dashed browser/Katana paths should not be interpreted as proof that all their network traffic is blocked by the guard.
- **RAG layer:** fully implemented and tested offline; nothing consumes it at runtime until the experts exist (batch 3).

## 3. Actual end-to-end flows

### Flow A: recon only

1. `run_recon.py` accepts a target, optional extra scope entries, optional credentials, an optional repeatable `--session-cookie NAME=VALUE`, output path, crawl limits, RPS, and optional Playwright/Katana/Gemini switches.
2. `ReconAgent` creates a `ScopeGuard` from the target plus any extra `--scope` values.
3. **Auth phase, in precedence order:** operator-supplied session cookie (verified live by a probe that must not land on `401/403` or a login redirect) → credential auto-login → unauthenticated. All paths share `_crawl_authenticated` for the bounded second crawl and protected-surface probe.
4. The crawler never fetches logout-shaped surfaces (`RE_LOGOUT_URL`): they are recorded as endpoints with an explanatory note in both the HTTP and browser crawls, preserving the session for later requests.
5. Recon aggregates endpoints, auth observations, technology hints, crawl counters, and notes into the Pydantic `SiteMap`; `stats.scope_blocked` counts each block exactly once (guard counters are the single source of truth).
6. `run_recon.py` serializes the site map JSON and prints a summary.

### Flow B: planning from an existing site map

Unchanged from the previous snapshot: `RuleEngine` creates and scores candidates; the optional LLM may keep/drop/rerank existing task IDs within a ±20 priority bound and cannot add tasks; the planner serializes `AttackPlan` JSON. A plan is not an execution or a finding.

### Flow C: combined LangGraph run

Unchanged: `orchestration/graph.py` provides `START → recon → planner → END` plus recon-only wiring. `session_cookies` now flows through the LangGraph state alongside credentials.

### Flow D: RAG ingestion and retrieval (new)

1. `python -m rag.ingest [classes...]` parses and validates the entire class corpus **before touching the index** (required keys, nonempty fields/body, filename/ID and class/directory agreement, allowed kinds, duplicate IDs).
2. Chunks are embedded (default MiniLM `all-MiniLM-L6-v2`, 384-dim; custom embedders must declare a stable `embedding_identity`) and stored in per-class collections with a version block: identity, dimension, embedded-document format, `building → ready` lifecycle, and a content-addressed corpus manifest.
3. Re-ingestion is idempotent by content hash; identity changes or legacy indexes trigger a safe full rebuild (embeddings computed before the old index is deleted; an abandoned rebuild stays `building` and is rejected at query time).
4. `get_retriever(class)` returns the hybrid (RRF over BM25 + vector) when the index is usable; a missing, incomplete, incompatible, or stale index degrades to lexical-only with a logged warning. Cross-class leakage is impossible by construction: every engine loads exactly one class.

Full details, diagrams, and the empirical rationale for hybrid fusion: [`rag/README.md`](../rag/README.md).

## 4. Repository map with source links

| Area | Files and links | Current role |
|---|---|---|
| Public overview | [`README.md`](../README.md) | Concept and planned workflow. Some implementation-status wording predates the RAG layer. |
| Recon orchestration | [`recon_agent.py`](../agents/recon/recon_agent.py), [`run_recon.py`](../run_recon.py) | Phase-composed recon pipeline and CLI; session-cookie auth; logout-surface avoidance. |
| Recon contracts and HTTP | [`models.py`](../agents/recon/core/models.py), [`http_client.py`](../agents/recon/core/http_client.py) | Pydantic site-map schema; scope-aware HTTPX wrapper with surfaced partial-read errors. |
| Recon crawlers | [`crawler.py`](../agents/recon/crawlers/crawler.py), [`browser_crawler.py`](../agents/recon/crawlers/browser_crawler.py), [`katana_crawler.py`](../agents/recon/crawlers/katana_crawler.py) | HTTP BFS crawl, optional Playwright observation (capture errors surfaced and summarized), optional Katana subprocess. |
| Recon scanners | [`param_probe.py`](../agents/recon/scanners/param_probe.py), [`auth_detector.py`](../agents/recon/scanners/auth_detector.py), [`fingerprint.py`](../agents/recon/scanners/fingerprint.py), [`gemini_planner.py`](../agents/recon/planners/gemini_planner.py) | Reflection probes (echo-context classification), auth detection, fingerprints, optional Gemini path proposals. |
| Scope check | [`scope_guard.py`](../safety/scope_guard.py) | Host allow-list, optional port matching, optional DNS pinning, JSONL audit; every block counted once. |
| Attack planner | [`planner.py`](../agents/planner/planner.py), [`rule_engine.py`](../agents/planner/engine/rule_engine.py), [`plan_models.py`](../agents/planner/models/plan_models.py), [`llm_client.py`](../agents/planner/client/llm_client.py), [`run_planner.py`](../run_planner.py) | Deterministic scoring plus optional LLM reranking. |
| Knowledge corpus | [`knowledge/`](../knowledge/README.md) | 41 retrieval chunks, 7 classes, per-class context maps, provenance manifest, format-gated by tests. |
| RAG layer | [`rag/retriever.py`](../rag/retriever.py), [`rag/ingest.py`](../rag/ingest.py), [`rag/README.md`](../rag/README.md) | BM25 + vector + hybrid retrieval; versioned idempotent ingestion; staleness detection. |
| Graph | [`graph.py`](../orchestration/graph.py) | Recon-only and recon-to-planner LangGraph graphs. |
| Lab | [`docker-compose.yml`](../lab/docker-compose.yml), [`validate_juiceshop.py`](../scripts/validate_juiceshop.py) | Juice Shop Compose target and manual validation script. |
| Tests | [`test_recon.py`](../tests/test_recon.py), [`test_planner.py`](../tests/test_planner.py), [`test_knowledge.py`](../tests/test_knowledge.py), [`test_rag.py`](../tests/test_rag.py), [`mock_app.py`](../tests/mock_app.py) | 105 test methods; suite green as of this snapshot, no network needed (one env-gated real-model check). |
| Training resources | [`training_resources/`](../training_resources/) | HackTricks + PayloadsAllTheThings corpora and enrichment pipeline; now double as the RAG knowledge source and few-shot exemplar pools. |
| Expert design | [`EXPERT_AGENTS_SPEC.md`](../agents/experts/EXPERT_AGENTS_SPEC.md) | Specification only; its RAG prerequisites are now satisfied by `knowledge/` + `rag/`. Expert code is the next build (batch 3). |

## 5. Current components: behavior and rules

### 5.1 Recon CLI and `ReconAgent` (updated)

Same nine-phase sequence as the previous snapshot, plus the auth and logout behavior in Flow A. Recent hardening (all regression-tested): browser capture errors are counted and summarized instead of silently swallowed; partial HTTP body reads are marked as errors instead of passing as complete; the authenticated-crawl block is shared by all auth paths.

### 5.2 `ScopeGuard` and HTTPX path

Unchanged in substance from the previous snapshot, including its documented gaps (below). `pin_dns` still compares DNS answers without binding the HTTPX socket; TLS verification is still disabled for recon clients; the CLI still auto-scopes the supplied target.

### 5.3–5.4 Playwright and Katana paths

Unchanged. The browser path now avoids navigating logout links and surfaces capture failures, but the `is_allowed` callback remains an observer, not an interceptor.

### 5.5 Planner and priority rules

Unchanged. Seven classes, impact-weighted scoring, optional bounded LLM reranking with deterministic fallback.

### 5.6 RAG layer (new)

See Flow D and [`rag/README.md`](../rag/README.md). Key guarantees, each with offline regressions: uniform query rejection (no embedding calls), per-class isolation, validate-before-mutate ingestion, embedding-identity compatibility (model + format + dimension), building→ready rebuild lifecycle that cannot masquerade as complete, content-manifest staleness detection, and factory fallback to lexical retrieval. The real-model end-to-end check is env-gated (`GATECOUNSEL_EMBEDDINGS_E2E=1`); extending it to all seven classes is batch 4 of the RAG plan.

### 5.7 Data contracts and orchestration

Unchanged contracts (`SiteMap`, `PlanTask`/`AttackPlan`, dict-shaped graph state). `ExpertVerdict` is **not yet frozen in code** — freezing it in `agents/expert_models.py` is the first step of the expert build, and the training datasets' 7-field schema drift against it remains an open, documented issue.

## 6. Current outputs and artifacts

| Artifact | Produced by | Meaning and limitation |
|---|---|---|
| `sitemap.json` | `run_recon.py` | Endpoint/auth/technology observations. Not a finding. |
| `plan.json` | `run_planner.py` | Candidate tasks. The tracked sample still names `server.vulnapp.id` — treat as unverified historical data; do not execute. |
| `rag/chroma_index/` | `rag/ingest.py` | Gitignored vector index; rebuilt from `knowledge/` at any time; versioned by embedding identity and corpus manifest. |
| Scope JSONL | Optional `--audit-log` | Guard decisions for Python-guarded URLs. |
| Training JSONL | `training_resources/` generators | Few-shot exemplar pools and enrichment candidates; not runtime inputs yet. |

## 7. Technologies: actual dependency picture (updated)

| Technology | Current use | Version/configuration state |
|---|---|---|
| Python | All implementation | 3.13 used in practice; still not pinned in metadata. |
| Pydantic | All typed contracts | `pydantic>=2.7`. |
| HTTPX | Guarded recon + LLM calls | `httpx>=0.27`; recon client sets `verify=False`. |
| Beautiful Soup 4 | HTML parsing | `beautifulsoup4>=4.12`. |
| Playwright Python | Optional browser recon | `playwright>=1.45`. |
| LangGraph | Optional state graph | `langgraph>=0.2`. |
| Rich | CLI formatting | `rich>=13.0`. |
| ChromaDB | Vector store for RAG | `chromadb>=0.5`; verified behavior against 1.5.0 (NotFoundError semantics, modify/hnsw metadata rules are version-tested by probes recorded in `rag/README.md`). |
| sentence-transformers | Default embedder (MiniLM) | `sentence-transformers>=3.0`; model cached after first use. |
| GLM (working decision) | Expert-stage LLM behind the OpenAI-compatible client | Not yet wired; chosen provider for batch 3, pending the refusal spike described in the RAG plan. |

## 8. Present but not connected to the pipeline

- The RAG layer is complete and tested but has no runtime consumer until the experts exist.
- `training_resources/` now feeds the knowledge corpus and few-shot pools; the DVWA knowledge base remains quarantined pending an authorization record or replacement (see [Training Resources Review](TRAINING_RESOURCES_REVIEW_SUMMARY.md) and its resolution update).
- `scripts/validate_juiceshop.py` still probes reachability before the guard is instantiated.
- The tracked `plan.json` remains a generated candidate plan naming an external-looking host without an authorization record.
- "Hackbot" naming remnants persist in loggers/container names in places.

## 9. Missing stages compared with the target MVP

| Desired stage | Current equivalent | What is missing |
|---|---|---|
| Versioned scope policy | `ScopeGuard(targets=...)` | Full typed policy with scheme/host/port/address/method/expiry/budgets/authorization record. |
| Isolated reproducible custom lab | Juice Shop Compose + test mock | Custom app with seeded five-class cases, reset, health check, egress-isolated network. |
| One broker for all traffic | `ScopedHttpClient` for HTTPX only | Browser request interception, Katana containment, shared per-run budget and central audit. |
| Five-class typed planning gated for the MVP profile | Seven-class `RuleEngine` | MVP profile switch enabling exactly the five MVP classes. |
| Reasoning-only specialists | **RAG substrate built**; spec written | `ExpertVerdict` freeze, `BaseExpert` + XSS-first experts on the GLM client, dispatch, experts node (batch 3). |
| Controlled execution | None | Allowlisted operations behind one broker. |
| Evidence verification | None | Class-specific positive/negative criteria and verdicts. |
| Sanitized reports and deterministic gate | None | Canonical finding JSON, Markdown view, redaction, gate decision. |
| Full local/CI run | Separate CLI commands; partial graph | One command, artifacts, GitHub Actions, unconditional cleanup. |

## 10. Current architecture versus target architecture

Same shape as the previous snapshot's table, with two rows moved: expert knowledge retrieval moved from "planned" to "implemented substrate" (corpus + retrieval, awaiting expert consumers), and the model plane now has a concrete working decision (GLM flash over the OpenAI-compatible client, separate from target traffic). Everything from the Exploit Agent onward remains unimplemented. For build order and acceptance gates see [Target MVP Architecture](TARGET_MVP_ARCHITECTURE.md); for the expert-stage sequence see [`agents/experts/EXPERT_AGENTS_SPEC.md`](../agents/experts/EXPERT_AGENTS_SPEC.md) and the RAG plan's remaining batches 3–4.
