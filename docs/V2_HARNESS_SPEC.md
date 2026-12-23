# KRONOS V2 Harness Specification

Status: initial implementation contract for milestones 2–3 and the first bounded lab workflow.  
Runtime owner: KRONOS.  
Inference default: local Ollama.  
OpenCode: optional adapter; not part of this foundation.

## Goals and boundaries

KRONOS owns application lifecycle, assessment identity, sessions, context, model routing, tool schemas, policy, approvals, evidence, events and durable state. A model can propose a tool call, but it cannot authorize or execute one. Every tool request is validated by the KRONOS registry and policy service before the adapter runs.

The initial runtime supports local knowledge lookup and passive HTTP response inspection. It has no arbitrary shell tool, exploit payload runner, or unrestricted subprocess adapter. Active testing remains disabled in the checked-in scope configuration.

## Component contracts

| Component | Contract |
|---|---|
| `SessionStore` | Create/load sessions keyed by session and assessment ID; append user, assistant and tool messages; persist conversation metadata and task status in SQLite. |
| `ContextManager` | Bound messages and tool descriptions to a configured context budget; reserve output tokens; never discard the current user request. |
| `ProviderRegistry` | Resolve a provider name to a `complete(messages, model, options)` implementation. Initial provider is the existing Ollama client. |
| `ModelRouter` | Resolve a task role to provider/model/capability metadata. Missing providers/models are errors; fallback is explicit and reported. |
| `ToolRegistry` | Register unique typed tools, validate object arguments against a small JSON Schema subset, and expose only tools enabled for the current runtime. |
| `PolicyEngine` | Validate assessment ID, authorization state, target, exclusions, profile, impact and approval before every execution. LLM output has no policy authority. |
| `ApprovalManager` | Low impact passive checks may proceed automatically for an authorized assessment. Intrusive impact requires a recorded operator approval bound to assessment, tool, target and request digest. |
| `EventStore` | Append timestamped JSONL events for session, model, tool, policy and approval transitions. Events are append-only and include correlation IDs. |
| `TaskStateStore` | Persist task status and bounded step count so interrupted work is visible and cannot resume as an unbounded loop. |
| `EvidenceStore` | Preserve the original artifact and SHA-256, then attach structured adapter observations as derived evidence referencing that artifact. |

## Session lifecycle

1. Create a session with an assessment ID, objective, selected role and declared target.
2. Resolve the assessment against scope configuration before any execution tool is made available.
3. Append the user request and emit `session.created`.
4. Assemble a context window with system prompt, bounded conversation, objective, scope summary and registered tool schemas.
5. Invoke the selected model provider. Persist model/provider and token/latency metadata.
6. Parse a structured response. A tool call must name a registered tool and provide schema-valid arguments.
7. Validate assessment and target through the policy service, then evaluate approval requirements.
8. Execute one bounded adapter call, preserve output and evidence references, emit events, and append the tool result.
9. Stop after a configured step limit, completion, cancellation, policy denial or provider/tool error. Persist the terminal state.

The initial native runtime exposes a single bounded `execute_tool` call. An iterative model-driven planner can be added after tool/provider contracts are exercised; no model is trusted to terminate itself.

## Provider and model contract

Providers accept normalized chat messages and return `{provider, model, text, metrics}`. Provider errors remain explicit. Model metadata records provider ID, model ID, context size, structured output, tool calling, coding/reasoning tags and resource class. Capability metadata is a routing hint, not evidence that a model behaves correctly. Tool schemas are enforced in KRONOS regardless of model capability.

The current Ollama role configuration remains the source of model names and context sizes. OpenCode, if added later, receives only KRONOS-validated tool interfaces and session mappings; it cannot create independent authorization or bypass policy.

## Tool contract

A tool definition contains a stable name, description, JSON Schema object, impact class, profile, timeout, and callable adapter. Inputs reject unknown properties and wrong types. Outputs are structured JSON with tool name, target, start/end time, status, observations and evidence reference. Each controlled adapter receives and enforces a bounded timeout; the first synchronous adapter cannot be interrupted in flight, so its short timeout is the cancellation bound.

Initial tools:

- `search_archive`: local read-only lexical/identifier retrieval; no target required.
- `inspect_http_headers`: one HTTP `HEAD` request to an explicitly authorized HTTP(S) target; redirects are not followed; response headers and status are evidence. It is classified passive/low impact and uses a short timeout.
- `inspect_cors`: one HTTP `OPTIONS` request with a fixed KRONOS probe origin; redirects are not followed. It records CORS response headers without sending application data.
- `inspect_tls`: for HTTPS targets only, one verified TLS handshake that records negotiated protocol, cipher and certificate metadata.
- `test_reflected_marker`: in the explicitly enabled `web_active_safe` profile, one GET request adds a unique inert query marker and examines at most 128 KiB of response body for reflection. A match is an inferred lead, not proof of XSS.

No agent tool can execute arbitrary shell commands or pass model-generated command text to a process.

## Policy and approvals

Scope remains disabled unless configuration says `authorization: AUTHORIZED`, names an assessment ID, and includes the exact target or a matching allowed domain/network. Exclusions take precedence. Assessment ID and target are checked independently for every execution. Passive tools require valid scope but do not require `active_testing_enabled`. The `web_active_safe` profile requires active testing to be explicitly enabled. Registered tools are selected by target scheme and the whole profile is preflighted against policy before execution. Port/protocol and rate/concurrency limits apply; intrusive impact requires a matching one-time approval.

“Permissive” means registered low and medium impact actions need no extra approval after scope validation; active profiles still require `active_testing_enabled`. It never converts an unauthorized target to authorized and does not auto-approve high-impact or intrusive testing.

## Persistence and events

The initial local state uses SQLite under `state/kronos.db`; the append-only event log uses JSON Lines under `logs/`. Sessions and task state can be reconstructed from SQLite. Evidence files are content-addressed and immutable. State writes use SQLite transactions. Event fields include schema version, event ID, UTC timestamp, assessment ID, session ID, task ID, actor, event type and payload.

## First lab workflow

The workflow supports target-selected `web_baseline` and scope-gated `web_active_safe` profiles against authorized targets. HTTP targets receive header/CORS checks and HTTPS also receives TLS inspection. The active-safe profile adds one inert query reflection check. `--model-analysis` sends collected observations and results to the configured local model for advisory assessment, records provider/model metadata and stores the response as evidence. Model analysis is separate from observed results and does not authorize tool execution. No profile attempts authentication, mutates data, fuzzes inputs or follows redirects. Findings are inferred leads, not confirmed vulnerabilities. The repository ships an example lab scope file, but the live default remains unconfigured and disabled. Operators must deliberately copy/edit scope configuration before a request is allowed.

## Test contract

Unit tests use fake providers and local in-process HTTP servers. They cover session recovery, context bounds, routing failures, schema rejection, target/exclusion denial, approval binding, event persistence, timeout handling and evidence provenance. No normal test requires Ollama, OpenCode or a public network target.
