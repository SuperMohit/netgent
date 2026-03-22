# AI Agent Observability Stack — Architecture Spec

**Codename:** Netgent  
**Core Idea:** Codeless, framework-agnostic observability for AI agents using eBPF network interception

---

## Problem Statement

AI agents are non-deterministic, multi-step, and multi-system. A single agent run may involve multiple LLM calls, tool invocations, database queries, vector searches, and inter-agent messages; all with branching logic decided at runtime.

Current observability tools (LangSmith, Arize, Helicone) require SDK instrumentation they are coupled, intrusive, and framework-specific. Traditional APM cannot model agent behavior. Traditional LLM observability sees LLM calls in isolation.

**Goal:** Build an observability stack that intercepts agent traffic at the network layer, reconstructs causal execution graphs, and enables record-replay debugging — all without any code changes.

---

## System Architecture Overview

```
┌─────────────────────────────────────────────────┐
│                 AI Agent Runtime                 │
│   ┌──────────┐  ┌──────────┐  ┌──────────────┐  │
│   │ LLM API  │  │  Tool    │  │  DB & Vector │  │
│   │  Calls   │  │  Calls   │  │   Queries       │
│   └────┬─────┘  └────┬─────┘  └──────┬───────┘  │
│        │              │               │          │
└────────┼──────────────┼───────────────┼──────────┘
         │              │               │
         ▼              ▼               ▼
┌─────────────────────────────────────────────────┐
│           eBPF Capture Layer                     │
│         (Kernel-space interception)              │
└────────────────────┬────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────┐
│            Protocol Decoder                      │
│       (HTTP, SQL, gRPC, LLM API formats)         │
└────────────────────┬────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────┐
│           Trace Reconstructor                    │
│            (Causal DAG builder)                   │
└──────┬─────────────┬─────────────┬──────────────┘
       │             │             │
       ▼             ▼             ▼
┌──────────┐  ┌───────────┐  ┌──────────┐
│ Graph DB │  │Time-series│  │  Blob    │
│ (Causal  │  │ DB (Cost  │  │  Store   │
│  traces) │  │ & metrics)│  │(Raw recs)│
└──────┬───┘  └─────┬─────┘  └────┬─────┘
       │            │              │
       ▼            ▼              ▼
┌──────────┐  ┌───────────┐  ┌──────────┐
│ Record & │  │   Drift   │  │   Cost   │
│  Replay  │  │ Detection │  │ Analysis │
└──────────┘  └───────────┘  └──────────┘
       │            │              │
       └────────────┼──────────────┘
                    ▼
          ┌─────────────────┐
          │ Dashboard & API │
          └─────────────────┘
```

---

## eBPF Capture Mechanics

### Probe Attachment Points

Four syscall probes provide complete visibility into agent network activity:

| Probe | Syscall | What it captures | Why it matters |
|-------|---------|-----------------|----------------|
| kprobe | `connect()` | Destination IP:port | Classifies connection type before data flows |
| kprobe | `write()` | Outbound payload | Captures requests to LLMs, tools, DBs |
| kprobe | `read()` | Inbound payload | Captures LLM responses, query results |
| kprobe | `close()` | Connection teardown | Marks connection lifecycle end |

### Connection Classification

On `connect()`, the eBPF program writes to a hash map keyed by `(PID, FD)`:

```
PID:4821 FD:7  → api.openai.com:443    → Type: LLM_API (OpenAI)
PID:4821 FD:9  → 10.0.1.5:5432         → Type: POSTGRES
PID:4821 FD:11 → qdrant:6334           → Type: VECTOR_DB (Qdrant)
```

Every subsequent `write()`/`read()` on that FD is already tagged with its destination type.

### TLS Interception (Critical Design Decision)

All LLM API traffic is HTTPS (TLS-encrypted). Socket-level kprobes on `write()`/`read()` only see ciphertext.

**Solution:** Use **uprobes** on TLS library functions to capture plaintext before encryption / after decryption.

**Outbound path (agent sends LLM request):**

```
App calls SSL_write(plaintext JSON body)
    │
    ▼
uprobe on SSL_write ◄── CAPTURE POINT (plaintext visible here)
    │
    ▼
TLS encryption
    │
    ▼
kprobe on write() ← sees encrypted bytes (useless)
    │
    ▼
Network (ciphertext)
```

**Inbound path (agent receives LLM response):**

```
Network (ciphertext)
    │
    ▼
kprobe on read() ← sees encrypted bytes (useless)
    │
    ▼
TLS decryption
    │
    ▼
uretprobe on SSL_read ◄── CAPTURE POINT (plaintext visible here)
    │
    ▼
App receives plaintext JSON response
```

**TLS Library Detection:** Inspect `/proc/PID/maps` at startup to identify linked TLS library:
- OpenSSL → hook `SSL_write` / `SSL_read`
- BoringSSL → slightly different symbols
- rustls → different function signatures
- Go `crypto/tls` → Go-specific probes on `(*Conn).Write` (harder due to goroutine model)

### eBPF Internal Architecture

```
┌────────────────────────────────────────────────────┐
│                 eBPF Programs                       │
│  PID filter → FD-to-connection map → payload copy   │
│                                                     │
│  ┌─────────────────┐      ┌─────────────────────┐   │
│  │   eBPF Maps     │      │    Ring Buffer      │  │
│  │ Connection table │      │ Events to userspace │ │
│  │ PID index        │      │                     │  │
│  └─────────────────┘      └──────────┬──────────┘  │
└──────────────────────────────────────┼─────────────┘
                                       │
                                       ▼
                              ┌─────────────────┐
                              │    Collector     │
                              │ (Ring buf reader)│
                              │    Userspace     │
                              └─────────────────┘
```

### Payload Size Handling

eBPF programs have ~512 byte stack limits. Large LLM prompts (100KB+) can't be captured in a single event.

**Solution: Chunked capture**
1. eBPF program reads first 4KB, pushes to ring buffer
2. Tail calls or per-CPU arrays capture additional chunks
3. Userspace collector reassembles
4. First 4-8KB typically sufficient (HTTP headers + tool_use blocks)
5. Full prompt recording is optional/configurable

### Performance Characteristics

- Probes fire only on network syscalls (~5-20 per second for active agent)
- Hot path: PID filter check → connection map lookup → ring buffer copy
- Per-call overhead: microseconds
- Expected total overhead: <1% CPU (LLM calls are seconds; capture is microseconds)

---

## Event Correlation Engine

Three rules reconstruct the causal DAG from raw captured events:

### 1. Temporal Correlation

Events within a causal window (configurable, typically 50-100ms) are candidates for correlation.

Example: LLM response arrives at `t=1200ms` with a `tool_use` block → Postgres query fires at `t=1205ms` → 5ms gap = same causal window.

### 2. Content Correlation (strongest signal, unique to AI agents)

LLM API responses contain structured `tool_use` blocks with explicit function names and arguments. Match these against actual outbound requests:

```
LLM response contains: tool_use(name="sql_query", args="SELECT * FROM users WHERE id=42")
                                    ↕ CONTENT MATCH
Postgres wire protocol:  SELECT * FROM users WHERE id=42
```

### 3. Process Correlation

PID + thread ID from eBPF partitions the event stream. Prevents cross-contamination in multi-agent setups.

### Reconstructed Trace Example

```
Incoming request
    │
    ▼
LLM call #1 — planning (2.4k tokens · 1.2s · $0.04)
    │
    ▼
web_search tool (340ms)
    │
    ▼
LLM call #2 — synthesis (3.1k tokens · 1.8s · $0.06)
    │
    ├──────────── parallel ────────────┐
    ▼                                  ▼
SQL query (200ms)              Vector search (150ms)
    │                                  │
    └──────────────┬───────────────────┘
                   ▼
LLM call #3 — final answer (1.9k tokens · 0.9s · $0.03)
    │
    ▼
Response to user

Total: 7.4k tokens · 4.6s end-to-end · $0.13 · 3 LLM calls · 3 tool calls
```

---

## Tool Call Capture Strategy

### Network tool calls (captured natively via eBPF)

Any tool call that crosses the network boundary — external APIs, databases, vector stores, inter-agent messages — is automatically captured. This covers the majority of agent tool usage.

### Local/in-process tool calls (indirect capture)

Local function calls (e.g., a calculator tool, file reader) never hit the network and are invisible to eBPF.

**Workaround:** Reconstruct from LLM conversation traffic. The LLM response contains the `tool_use` block (function name + arguments), and the next LLM request contains the `tool_result` (output). Both cross the network (agent ↔ LLM API), so the full tool call chain is reconstructable even without seeing the local execution.

**What you lose:** Internal execution details of the local tool (latency, errors, intermediate steps).

**Optional SDK:** Lightweight, opt-in instrumentation for that last 10% of in-process tooling detail. Keeps the "codeless by default" philosophy.

---

## Protocol Decoder Architecture

Pluggable parsers for different wire protocols:

| Protocol | What it parses | Key data extracted |
|----------|---------------|-------------------|
| Anthropic API | HTTPS JSON | Model, messages, tool_use/tool_result, token counts |
| OpenAI API | HTTPS JSON | Model, messages, function_call, usage |
| Google AI API | HTTPS JSON | Model, contents, function declarations |
| Postgres | Wire protocol | SQL queries, results, error codes |
| MySQL | Wire protocol | SQL queries, results |
| MongoDB | Wire protocol | BSON queries, collections |
| Redis | RESP protocol | Commands, keys |
| Pinecone | HTTPS/gRPC | Vector queries, namespaces |
| Qdrant | gRPC | Search requests, collection names |
| Weaviate | HTTPS | GraphQL queries |
| Generic HTTP | Headers + body | URL, method, status, latency |
| gRPC | HTTP/2 frames | Service, method, protobuf payload |

Parsers written in Go or Rust, loaded as pluggable modules. Community can contribute new parsers (similar to Keploy's DB protocol parser model).

---

## Storage Layer

### Graph DB (Neo4j / DGraph)

Stores causal trace DAGs. Enables pattern queries across traces:
- "Show all executions where the agent made >3 LLM calls before responding"
- "Find traces where a tool call failed and the agent retried with a different tool"
- "Which tool selection patterns lead to the longest execution times?"

### Time-Series DB (InfluxDB / TimescaleDB)

Token consumption, cost, latency metrics over time. Powers dashboards and alerting.

### Blob Store (S3 / MinIO)

Raw recorded payloads for full-fidelity replay. Complete LLM prompts/responses, tool call payloads.

---

## Record & Replay Engine (Deep Dive)

### Recording Data Model

Each agent execution produces one immutable recording, content-addressed by SHA-256 for deduplication:

```
Recording (one per agent execution)
├── Execution metadata       — ID, timestamp, PID, duration
├── Trigger event            — Incoming request / cron / message
├── LLM call events          — Full prompt + response, model, tokens, latency, cost
├── Tool call events         — Function name + args + result, network req/res captured
├── DB / vector events       — Query + result set, wire protocol payload
├── Causal graph             — DAG of event dependencies (which output caused which input)
├── Environment snapshot     — Env vars, config, model version
└── Timing profile           — Wall clock per event edge
```

Every external interaction is captured with full request + response payloads. The causal graph preserves the dependency structure so replay can respect ordering.

### Three Replay Modes

#### Mode 1: Deterministic Replay

Re-run the agent, but every external call returns the recorded response.

```
Agent code → Mock server (returns recorded data) → Same output
```

- LLM calls, tool calls, DB queries all served from the recording
- Zero external dependencies needed
- **Use case:** Debug exactly what happened. Step through the recorded execution with breakpoints, inspect every prompt, understand why the agent chose tool A over tool B.

#### Mode 2: Live Diff Replay

Re-run the agent against live services, diff every response against the recording.

```
Agent code → Live services (real LLM, real DB) → Diff engine (live vs recorded)
```

- Detects behavioral drift: did the agent make the same decisions?
- Structural diff on tool selection, semantic diff on LLM outputs
- **Use case:** After a model upgrade or prompt change, replay production traces against the new version. See if the agent still makes the same tool selections and produces equivalent outputs.

#### Mode 3: Partial Replay (Hybrid) — Key Differentiator

Mock some dependencies, hit live services for others.

```
Agent code → Mock: DB + vector (recorded data)
           → Live: LLM API (new prompt)
           → Isolated test result
```

- Test prompt changes without reprovisioning infrastructure
- DB returns recorded data, LLM runs live with new prompt
- **Use case:** Test a prompt improvement with controlled variables. Mock the database and vector store (deterministic context), but hit the live LLM with the new prompt to see if it produces better answers.

This is the primary product differentiator. Nobody else offers per-dependency mock/live routing. It turns agent debugging from "reproduce in production and pray" into controlled experimentation.

### Replay Orchestrator Architecture

The orchestrator is a transparent proxy between the agent and the outside world. Agent code runs completely unmodified — it doesn't know it's being replayed.

```
Agent under replay
        │
        ▼
┌──────────────────────────────────────────┐
│          Replay Orchestrator             │
│  ┌─────────────────┐ ┌────────────────┐  │
│  │ Request matcher  │ │ Routing table  │ │
│  │ Fuzzy + exact    │ │ Mock vs live   │ │
│  │ match            │ │ per dest       │ │
│  └─────────────────┘ └────────────────┘  │
└──────┬───────────────────────┬───────────┘
       │                       │
  Match found             No match / live
       │                       │
       ▼                       ▼
┌──────────────┐     ┌──────────────────┐
│Return recorded│     │Forward to live  │
│(from blob)   │     │(capture result)  │
└──────┬───────┘     └────────┬─────────┘
       │                      │
       ▼                      ▼
┌──────────────┐     ┌──────────────────┐
│Timing sim    │     │Diff engine       │
│(inject orig  │     │(live vs recorded │
│ latency)     │     │ response)        │
└──────┬───────┘     └────────┬─────────┘
       │                      │
       └──────────┬───────────┘
                  ▼
       ┌─────────────────────┐
       │   Replay report     │
       │ Execution diff,     │
       │ divergence points,  │
       │ cost delta          │
       └─────────────────────┘
```

### Request Matcher

LLM API requests won't be byte-identical on replay (timestamps change, request IDs change). The matcher uses multiple strategies:

| Strategy | Speed | When to use |
|----------|-------|-------------|
| Exact hash | Fastest | DB queries that are literally identical |
| Structural match | Fast | Same model, same tool defs, same message structure |
| Fuzzy match | Slower | LLM prompts where system prompt is identical but user message varies |

Configurable similarity thresholds per destination type.

### Timing Simulation

Returning recorded responses instantly (0ms vs original 1.2s LLM latency) can mask timing-dependent bugs — race conditions in parallel tool calls, timeout handling, retry logic. The orchestrator optionally injects the original recorded latency to reproduce real-world timing behavior.

### Diff Engine

Three comparison modes for Mode 2 (live diff) replay:

**Structural diff** — Did the agent make the same decisions? Same tools in the same order? Same model selected? Same DB query issued? This is a graph isomorphism check on the causal DAGs.

**Semantic diff** — Handles LLM output non-determinism. Two different phrasings of the same answer = "equivalent." A genuinely different conclusion = "divergence." Uses embedding similarity with configurable threshold, or schema-level comparison for structured outputs (JSON, function calls).

**Cost diff** — Delta in token consumption, latency, and dollar cost between recorded and replayed execution. Answers: did the new prompt version produce equivalent quality with fewer tokens?

### Replay Report

Every divergence point annotated with:
- Which event differed (LLM call #2, tool call #3, etc.)
- How it differed (different tool selected, different output content, higher cost)
- Severity classification (behavioral change vs cosmetic difference)
- Cost delta per event and total

This feeds directly into drift detection and CI/CD integration (fail a PR if replay regression is detected above threshold).

---

## Other Analysis Capabilities

### Drift & Regression Detection

Compare recorded agent behaviors over time. Flag when:
- Tool selection patterns shift for similar inputs
- Reasoning paths change unexpectedly
- Token consumption increases without corresponding quality improvement
- New error patterns emerge

### Cost & Token Flow Analysis

Map token consumption across the entire agent graph:
- Which sub-agent burns the most tokens?
- Which tool call patterns lead to the most expensive chains?
- Per-model cost breakdown across the trace
- Cost anomaly detection

---

## Engineering Challenges

1. **Go TLS probing** — Go's goroutine-based model doesn't work cleanly with standard uprobes. Need Go-specific probes on `crypto/tls.(*Conn).Write`.

2. **Streaming responses** — LLM APIs often use SSE (Server-Sent Events) for streaming. Need to buffer and reassemble chunked responses before parsing.

3. **Multi-agent correlation** — When agents call other agents, need to trace across process boundaries. Can use correlation IDs if present in headers, or fall back to temporal + content matching.

4. **eBPF kernel version requirements** — Modern eBPF features (ring buffers, BTF) require kernel 5.8+. Need fallback paths for older kernels or container environments.

5. **Container/K8s deployment** — eBPF programs need `CAP_SYS_ADMIN` or `CAP_BPF`. In Kubernetes, deploy as a DaemonSet with privileged access, similar to how Cilium or Falco operate.

---

## Comparison with Existing Tools

| Feature | This System | LangSmith | Arize | Helicone |
|---------|------------|-----------|-------|----------|
| Code changes required | None | SDK wrap | SDK wrap | Proxy/SDK |
| Framework agnostic | Yes (network layer) | LangChain-centric | Framework-specific | API proxy |
| DB/vector query capture | Native (eBPF) | Manual instrumentation | No | No |
| Causal trace graphs | DAG reconstruction | Linear spans | Linear spans | Request-level |
| Record & replay | Full execution replay | Partial | No | No |
| Cost analysis | Per-trace token flow | Per-call | Per-call | Per-call |
| Behavioral regression | Cross-trace drift detection | No | Drift monitoring | No |
| Multi-agent tracing | PID-level correlation | Manual | No | No |
