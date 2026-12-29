# Praxis Web UI — design & threat model

> **Status:** implemented — read-only scan orchestration by default; opt-in,
> loopback-only fix approval behind `--enable-fix` (v1.6.0, `FEAT-01`); since
> v3.0.0 the frontend is a zero-build modular ES-module app under
> `cli/core/web/public/` served through an explicit asset allowlist (§3, T6).
>
> This document exists because a web UI for Praxis is the one place where adding a
> feature means adding an **attack surface** to a security tool. A CLI runs with the
> privileges of the person who typed the command. A server runs with whatever
> privileges the person who *connected to it* has — and may have more.

---

## 1. What it is

A local web app for driving scans and managing scan projects:

- register projects (local directories or validated remote Git URLs)
- run single or concurrent scans (with optional test exclusion and custom external report directories)
- watch live progress
- browse findings (grouped/filterable per source: producing agent, secret scanner, governance, LLM review), Standards Matrix coverage across all eight standards (OWASP LLM Top 10, MITRE ATLAS, NIST AI 600-1, AVID, OWASP ML, EU AI Act, ISO/IEC 42001, Google SAIF) with per-source filtering, and Agent BOM (ABOM)

In v3.0.0 this is a six-view app shell — **Overview** (executive posture only),
**Findings** (master-detail with a slide-over drawer), **Standards** (3-state
workspace), **Inventory** (ABOM & attack surface + agent roster), **Portfolio**
(multi-repo heatmap), and **Scans** — with hash routing and a responsive mobile
sidebar. Reuses the existing `Orchestrator` as the scan engine — the UI never
reimplements detection. The frontend is **zero-build vanilla ES modules served
from the CLI package** (`cli/core/web/public/`), with no bundler, no framework,
and no network fetch of external assets. Reports use the shared
`cli/core/output/html-theme.js`.

## 2. Threat model — the part that matters

Praxis reads source code, prints code excerpts in findings, and can **write code**
(`praxis fix` applies LLM-guided patches). Exposing that over HTTP is remote code
execution by design if done carelessly. Threats, ranked:

| # | Threat | Why it is serious | Mitigation in v1 |
|---|--------|-------------------|------------------|
| T1 | **Fix application over the network** | An endpoint that accepts a path and writes a patch is arbitrary code write on the host. Even "verified" patches are LLM-authored. | **Opt-in only** (`--enable-fix`, v1.6.0): fix endpoints exist only when the operator explicitly enables them, bind is hard-refused on non-loopback interfaces, and application requires a single-use nonce issued at preview time (see §2.1). Default remains read-only with no fix endpoints at all. |
| T2 | **Arbitrary filesystem read or unsafe Git clone via project paths** | A client-supplied path lets a caller scan `/`, read `~/.ssh`, or execute unsafe URL schemes. | Operators explicitly register local directories (resolved and pinned server-side) or validated remote Git URLs (`https://`, `http://`, `ssh://`, `git://`, `git@`, `gh:`/`github:`/`gitlab:`; `file://` and shell metacharacters are rejected, inline URL credentials are redacted before persistence, and clones run into an isolated temp workspace cleaned in `finally`). Clients send only project *ids*. |
| T3 | **Finding data leaks other projects** | Findings contain file paths and source excerpts. A multi-project UI that serves them to any caller leaks the whole workspace. | Every API call is scoped to a registered project id. No endpoint enumerates arbitrary paths. Loopback-only by default. |
| T4 | **Remote binding without auth** | `0.0.0.0` with no auth exposes everything above to the network. | **Loopback-only by default.** A non-loopback bind requires an explicit `--allow-remote` flag **and** refuses to start unless a token is provided; the token is required in a header. |
| T5 | **CSRF / DNS rebinding from a browser** | A malicious page can POST to `127.0.0.1:PORT` while the victim has the UI open. | Mutating endpoints require `X-Praxis-Client: praxis-web` plus same-origin `Origin` verification, and `GET` loopback requests validate strict `Host`/port headers against DNS rebinding. |
| T6 | **Path traversal in served assets** | Serving the frontend from disk invites `../../`. | The shell HTML is generated in memory and `/assets/*` is served **only** from an explicit in-memory allowlist (`STATIC_ASSETS`, pre-validated at startup to resolve inside `cli/core/web/public/` with a fixed MIME per entry — including the official `/assets/praxis-mark.svg` as `image/svg+xml; charset=utf-8`). The request path is never joined to a filesystem path — unknown, encoded-traversal, and direct-source paths all return `404`. The page CSP is `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:` (no `unsafe-inline` anywhere), so a traversal that reached an asset could not execute inline script either. |
| T7 | **Resource exhaustion** | 28 agents × many projects; a scan queue can be flooded. | Bounded concurrency, queue cap, max project count, per-request body limit, and in-memory per-IP rate limiting (180 req/min). |
| T8 | **Scan data egress** | `--deep` sends code to an LLM provider. | The UI does **not** enable `--deep`; LLM-backed analysis stays a CLI opt-in so egress is always an explicit human decision. |

### 2.1 Fix approval (`--enable-fix`, v1.6.0)

Gated by an explicit operator opt-in, designed so every layer fails closed:

1. **Loopback-only, hard refusal.** `--enable-fix` refuses to start on any
   non-loopback bind (`0.0.0.0`, LAN addresses). Accepted hosts are exactly
   `127.0.0.1`, `::1`, and `localhost`.
2. **Preview before write.** `POST /api/projects/:id/fix-preview` builds a
   fix plan with the same planner the CLI uses, cross-checks the finding
   against the server-side stored report (clients cannot invent findings),
   and returns the diff plus a **single-use nonce** bound to the previewed
   plan and the file's current content hash. Nothing is written.
3. **Nonce-gated apply.** `POST /api/projects/:id/fix` requires the nonce
   (missing, expired (TTL 5 min), replayed, or mismatched → HTTP 403),
   the existing CSRF/origin guards, a still-current file hash (TOCTOU
   guard), and plan revalidation. The nonce is consumed on use. Applied
   edits go through `applyPlan` and the same `.praxis/fixes.jsonl` ledger
   as CLI fixes, so `praxis fix undo <projectRoot>` reverses web-applied fixes too.
4. **Human in the loop.** The diff is rendered in the UI; approval is a
   deliberate click. Without `--enable-fix` the UI renders no fix controls
   and the endpoints return 404.
5. **Serialized applies and bounded streams.** A per-project lock prevents
   concurrent nonce races; malformed/oversized bodies return `400`/`413`;
   SSE is capped at 32 connections with keepalive and cleanup.
6. **Honest remote auth.** The non-secret shell bootstrap advertises remote-auth
   mode before API calls, so the token modal opens without pre-auth `401`
   console errors. Remote startup prints an explicit plaintext-HTTP/TLS warning.

Residual risks accepted explicitly: the planner is still LLM-authored (the
preview is the human review gate, identical in spirit to CLI `fix`
interactive); a local process running as the same user can read the nonce
from the preview response (loopback is not a boundary against local
attackers — see §4); nonces live in memory, so a server restart invalidates
outstanding previews (fail-closed, by design).

### Explicit non-goals for v1

- No authentication, no multi-user, no tenancy (it binds to loopback).
- No fix application by default (opt-in loopback-only `--enable-fix` since
  v1.6.0 — §2.1); no `--agentic`, no `--deep` in the UI.
- No remote/multi-tenant deployment story. Exposing this to a network is out of scope
  until there is real auth, and shipping that is a separate, larger piece of work.

## 3. Shape

```
cli/commands/web.js          command wiring, bind/guard logic
cli/core/web/
  server.js                  node:http server, routing, guards, allowlist asset serving
  projects.js                project registry (pinned, resolved paths)
  jobs.js                    bounded job queue driving Orchestrator
  ui.js                      slim shell renderer + AGENT_ROSTER + STATIC_ASSETS allowlist
  portfolio.js               cross-project aggregates for the Portfolio heatmap
  public/                    zero-build frontend (served only via the STATIC_ASSETS allowlist)
    praxis-mark.svg          official Praxis shield mark (favicon, sidebar/topbar, Remote Auth, empty states)
    tokens.css               design tokens (colour/spacing/type, color-scheme dark + accent-color)
    layout.css               app shell, sidebar/topbar, drawer, modals, responsive rules
    components.css           cards, pills/badges (severity + evidence tier), tables, heatmap, diff, toasts
    api.js                   API client (anti-CSRF header, tab-scoped token, 401 modal retry, polling)
    state.js                 client store + server-injected bootstrap (agents/standards/version)
    router.js                hash router (#/overview, #/findings, #/standards, #/inventory, #/portfolio, #/scans)
    dom.js                   esc(), sevClass()/tierClass() closed-set sanitisers, delegated [data-action] router
    app.js                   bootstrap, chrome rendering (mode badge, LLM status), refresh loop
    views/overview.js        executive posture only (KPIs, tier/severity bars, Top-5 risks)
    views/findings.js        filterable findings workbench + slide-over detail drawer
    views/standards.js       3-state standards workspace over the live registry
    views/inventory.js       ABOM & attack surface + 28-agent roster with honest statuses
    views/portfolio.js       org KPIs + Projects × Categories heatmap + project management
    views/scans.js           launch form, live job progress, queued-job cancel
    views/modals.js          New Scan, Remote Auth, and Fix Preview (diff) modals
```

The shell links the official SVG mark as its favicon and sidebar lockup through
`/assets/praxis-mark.svg` (an allowlisted `STATIC_ASSETS` entry); the static HTML
report header embeds the same shield/loop/sparkle geometry inline so reports stay
fully self-contained offline. Native controls pick up the dark palette through
`color-scheme: dark` and `.field.topbar-select`.

Project registry and UI state are stored under `~/.praxis/web` (overridable via `PRAXIS_WEB_HOME`), and scan outputs/histories are written externally via `resolveScanDirs()` (`scan-results/<slug>/`, `PRAXIS_RESULTS_DIR`, or per-project `outputDir`), never inside local target repositories.

Endpoints (all project-scoped by id):

```
GET    /api/config                   server capabilities, default results root & non-secret `llm` status (provider/model/endpoint host/config source — CFG-01, never key material)
GET    /assets/*                     allowlisted frontend modules only (STATIC_ASSETS); everything else 404 (T6)
GET    /api/projects                 list registered projects
POST   /api/projects                 register local path or remote Git URL (+ optional outputDir)
PATCH  /api/projects/:id             update external outputDir
DELETE /api/projects/:id             unregister a project
POST   /api/projects/:id/scan        enqueue a scan (optional { excludeTests })
POST   /api/projects/:id/fix-preview preview a fix plan; issues a single-use nonce (--enable-fix only)
POST   /api/projects/:id/fix         apply a previewed plan by nonce (--enable-fix only)
GET    /api/projects/:id/report      full redacted JSON report (optional ?job=<id>)
GET    /api/jobs                     job states
GET    /api/jobs/:id                 single job status (used for authenticated polling)
GET    /api/jobs/:id/report          redacted JSON report for a specific job
POST   /api/jobs/:id/cancel          cancel a queued job
GET    /api/jobs/:id/events          SSE progress stream
GET    /api/agents                   built-in agent roster metadata
GET    /api/portfolio                multi-repo baselines + projects×categories heatmap aggregates
```

Job objects expose `scanComplete` / `scanErrorCount` / `intelStale` so partial
scans and stale intel are visible in job lists, not only inside reports.
Reports carry per-finding `source` provenance, `skippedAgents` (gated-off
agents by name), and `scanWarnings` (e.g. `intel-stale`).

## 4. Honest limitations

- Scanning still runs as the invoking user; the UI does not sandbox the scan.
- Loopback-only is the safe default, not a security boundary against a local attacker.
- Fix previews expire with the server process (in-memory nonces); a restart
  discards outstanding previews rather than persisting them to disk.
- Progress is best-effort; the orchestrator reports per-agent completion, not per-file.
- No incremental/streaming findings yet — the report renders after the scan finishes.