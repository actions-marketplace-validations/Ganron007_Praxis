# Praxis 3.0.0 — Final GA

**Release date:** 2026-12-19  
**Previous stable:** 2.3.0  
**Status:** Stable GA

Praxis 3.0.0 graduates the platform from Public Beta to Stable GA. This major release hardens Praxis itself against untrusted repositories and provider traffic, modernizes the runtime and toolchain, and preserves the Stage 2A/2B security controls through a fresh dual-benchmark and external-user E2E campaign.

## Breaking Changes

1. **Node.js `>=24.15.0` is required.** EOL Node 18 and 20, plus Node 22, are no longer supported. The release is tested on Node 24 LTS and Node 26 Active LTS across Linux and Windows.
2. **Strict `.env` allowlist and anti-hijack isolation (`P0-2`).** Only explicit Praxis/LLM configuration keys load from `.env`. A working-directory `OPENAI_BASE_URL` is ignored unless that same file supplies the matching `OPENAI_API_KEY`. Process-control, Git, proxy, and trust variables — including `GIT_SSH_COMMAND`, `PRAXIS_THREATPACK_TRUSTED_KEYS`, `NODE_OPTIONS`, and `PRAXIS_NPM_CLI_PATH` — must come from real environment variables.
3. **Safe dependency auditing (`P0-3`).** Yarn projects are audited directly from `yarn.lock`/`package.json` through OSV; repository-controlled `.yarnrc`/`yarn-path` files are never executed. npm and pnpm run through trusted absolute binaries in isolated, config-free temporary directories with lifecycle scripts disabled.
4. **Authenticated undo ledger (`P0-6`).** `praxis fix undo` requires `_afterHash` and non-empty reverse edits. Forged, truncated, symlinked, ADS, and Windows device-path ledger targets are refused without modifying source files.
5. **Strict provider transport (`P1-4`).** Non-loopback cleartext `http://` LLM endpoints are refused unless `PRAXIS_ALLOW_INSECURE_HTTP=1` is explicitly set. Provider redirects are disabled with `redirect: 'error'`, and credential-bearing errors are sanitized.
6. **Commander 15 CLI strictness.** Excess positional arguments now error by default. Removed `redteam` stubs still accept legacy arguments and print Praxis migration guidance; invalid numeric flags return clean `InvalidArgumentError` output instead of raw stack traces.

## Security

- **P0-1 — pre-LLM and output redaction:** classification prompts redact findings before serialization; `aiReason`, `aiFix`, audit JSON, and remediation plans strip raw and bare secret tokens, including after `matched` has been removed.
- **P0-2 — configuration isolation:** strict dotenv allowlist, endpoint/key pairing, empty-value precedence fixes, write sanitization, and transparent non-secret config provenance.
- **P0-3 — zero-RCE dependency audits:** Yarn OSV parsing, isolated npm/pnpm execution, trusted executable resolution, and no repository-controlled package-manager hooks.
- **P0-4 — trusted process execution:** new `cli/core/safe-exec.js` centralizes absolute-PATH resolution, npm/npx Node entrypoints, hardened Git arguments, and zero runtime `shell: true` / `execSync` command paths.
- **P0-5 — fail-closed ThreatPack:** removed the `fetchedRemote:false` authorization bypass; `'seed'` status requires exact version and canonical payload parity.
- **P0-6 — hash-bound undo:** mandatory after-hashes, non-empty reverse edits, symlink-safe ledger resolution, ADS/device/ambiguous-path rejection, and honest web ledger-failure reporting.
- **P1/P2 hardening:** stronger ReDoS and zero-length loop guards; serialized per-project web fix applies; preserved `400`/`413` body errors; 32-SSE cap with keepalive; explicit remote plaintext-HTTP/TLS warning; scoped auto-accept and fail-closed Git state; askpass/env clone credentials; async Git history grep; bounded MCP stdio probing and cleanup; symlink-contained plugin scaffolding.
- **Stage 3 E2E fixes:** `praxis init --from` now enters Hermes setup directly, uses native `fetch` with `redirect: 'error'` and a 15-second timeout, and rejects non-HTTPS URLs cleanly; remote-auth shell bootstrap advertises auth requirements before API calls, eliminating pre-auth `401` console errors.

## Changed

- **Runtime floor:** Node.js `>=24.15.0`; doctor messaging and Docker guidance updated to `node:24-alpine`.
- **TypeScript parser:** migrated abandoned `acorn-typescript` to maintained `@sveltejs/acorn-typescript@1.0.13`; added const type-parameter, decorator, assertion, enum, and parser-recovery regressions.
- **Production dependencies:** `commander@15.1.0`, `chalk@6.0.1`, `ora@10.0.0`, and `write-file-atomic@8.0.0`; `imurmurhash` is absent from the production tree.
- **Developer toolchain:** `eslint@10.17.0`, `@eslint/js@10.0.1`, and `globals@17.15.0`; all new `no-useless-assignment` and `preserve-caught-error` findings fixed without disabling recommended rules; `cross-spawn@7.1.2` resolves the prior dev advisory.
- **VS Code extension:** TypeScript `7.1.2`, `@types/node@^24.19.5`, and `@types/vscode@~1.85.0` aligned to the existing VS Code `^1.85.0` engine; explicit `"types": ["node"]`.
- **CI:** least-privilege `permissions: { contents: read }`; Ubuntu Node 24/26 and Windows Node 24 matrix; full-tree audit gate; `setup-node@v7.2.0`; `codeql-action/upload-sarif@v4.39.7`.
- **GitHub Action tags:** `v3.0.0` is immutable; floating `v3` tracks 3.x. `v2` remains pinned at `2.3.0`, and `v1` remains pinned at `1.6.0`.

## Fixed

- Native-fetch `init --from` flow and clean non-HTTPS rejection.
- Bare secret echoes in `aiReason`, `aiFix`, audit JSON, and remediation plans.
- Remote-auth pre-flight `401` console noise and duplicate unauthenticated polling.
- Commander 15 removed-command argument handling and invalid-integer diagnostics.
- POSIX npm CLI discovery, explicit Node-script override handling, and CRLF-stable MCP registry integrity across Linux/Windows CI.
- `scan standard --format compliance` now honors the selected standard and renders honest 3-state control statuses instead of the legacy OWASP-LLM/NIST summary.
- `project memory` now reads and mutates the same externalized scan-state directory used by scans, so persisted false-positive memory is visible and manageable.
- Web scans now label secret-scanner findings as proven evidence, matching CLI tier counts and strict CLI↔Web numerical parity.
- Unified Web UI and HTML report branding strictly to `Praxis`, including the sidebar lockup, report titles/footers, and offline SVG favicons.
- `pnpm audit` no longer receives the npm-only `--ignore-scripts` flag; lifecycle scripts remain disabled through the sanitized package-manager environment.
- Legacy compliance output now uses control-summary and `[FLAGGED]` wording with the same non-certification notice as selected-standard reports.
- CLI action failures, including insecure provider endpoint refusal, now print clean error messages without raw stack traces.
- Node 24/runtime, ESLint 10, TypeScript 7, and upgraded atomic-write compatibility.

## Measured Impact

OWASP BenchmarkPython, Meta CyberSecEval, the paired AI corpus, and Juice Shop retain **zero drift** from the v2.3.0 baseline. BenchProctor was refreshed to the new `2026.12.15` draw and Scorer `3.0.0`; its fresh measurements are reported separately below.

| Suite | Result |
| --- | --- |
| OWASP BenchmarkPython (1,230 cases) | Precision **89.3%**, Recall **68.1%**, FPR **4.8%**, Youden J **63.4**, off-category **62**, SARIF results **467** |
| BenchProctor 2026.12.15 (7 scoped targets, Scorer 3.0.0) | Naming precision **1.0** on all targets; expanded-scope Youden J **11.4–14.2** across **19 Python / 18 JS-TS categories** |
| Paired AI ground-truth corpus (56 cases) | Precision **100%**, Recall **100%**, FPR **0%** |
| Meta CyberSecEval | Prompt-injection recall **33.1%** at **0% FPR** over **119** benign controls |
| OWASP Juice Shop | **0** `AGENT_*` findings; **477** findings; score **11**, consistent with v2.3.0 |

### BenchProctor 2026.12.15 detail

`scripts/benchmark-suite.mjs` now invokes the consolidated `scripts/score_standalone.py`, consumes Scorer 3.0.0 schema-3 JSON, detects the release from each `expectedresults-YYYY.MM.DD.csv`, and retains the legacy per-language scorer fallback. No scanner rules were changed for this refresh.

| Target | Prior draw J | 2026.12.15 original-scope J | 2026.12.15 expanded J | TPR | FPR | Naming precision | Categories |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `python/flask` | 30.7 | 17.3 | 13.6 | 24.5% | 10.8% | 1.000 | 19 |
| `python/fastapi` | 34.0 | 18.0 | 14.2 | 24.1% | 9.9% | 1.000 | 19 |
| `python/django` | 26.7 | 17.0 | 13.4 | 21.5% | 8.1% | 1.000 | 19 |
| `javascript/express` | 16.7 | 10.9 | 14.1 | 34.3% | 20.3% | 1.000 | 18 |
| `javascript/koa` | 16.0 | 7.6 | 11.4 | 30.1% | 18.6% | 1.000 | 18 |
| `typescript/express_ts` | 16.7 | 10.9 | 14.1 | 35.6% | 21.6% | 1.000 | 18 |
| `typescript/nestjs` | 10.7 | 10.1 | 13.4 | 22.2% | 8.8% | 1.000 | 18 |

The original scope remains the prior 15-category declaration (14 where `xxe` is not published for JS/TS). The expanded scope adds only classes with existing Praxis JS/TS/Python producers: `loginjection` (CWE-117), `idor` (CWE-639), `tlsverify` (CWE-295), and `weak_password_hash` (CWE-916). `csv_injection` and `unverified_signature` have no existing Praxis producer; the C/C++-only `format_string` and `divide_by_zero` classes are outside this harness's language scope.

Corpus accounting note: the upstream changelog describes 35 cases per side, but the published standalone answer keys used here contain **17 vulnerable + 17 safe cases per category** for Flask/FastAPI/JS/TS and **11 + 11** for Django. The measurements use the shipped files verbatim.

## Verification Record

- **Tests:** **967** total — **966 passed**, **1 POSIX-only skip on Windows**, **0 failed**, **0 deprecation warnings** under `NODE_OPTIONS=--trace-deprecation`.
- **Lint:** ESLint 10 clean — **0 errors, 0 warnings**.
- **Audits:** **0 vulnerabilities** across root and VS Code extension, full and `--omit=dev` trees.
- **Determinism:** **0% drift**.
- **`release:check`:** **PASS**, including packed-tarball install smoke, zero-critical self-scan, extension compile/tests, and package exclusions.
- **External-user E2E:** installed `--omit=dev` tarball, cold profile, real targets, LLM classify/deep/review/swarm, local Ollama, DarkAI HTTP/stdio MCP, seven-tool MCP server, six report formats, hooks, policy, portable rules, guard/watch, Action simulation, and Browser MCP desktop flows.
- **Browser MCP note:** the available Browser MCP could not expose exact `390×844` device-metrics emulation; its fixed layout viewport remained `1205×1201`. The authorized same-origin `390×844` CSS/DOM fallback passed. Desktop views, remote auth, fix approval, replay/concurrency/TOCTOU negatives, and DFIR-Nexus byte-identical scan integrity passed. The final packed-tarball branding pass also verified the `Praxis` tab title, 232px sidebar lockup, all six views, Remote Auth eyebrow, HTML report shield/wordmark/badge, inline favicons, and `Praxis v3.0.0` footers with zero console errors or failed requests.

## Distribution

The GitHub release includes `praxis-sec-3.0.0.tgz` and `SHA256SUMS`. Use `Ganron007/Praxis@v3.0.0` to pin the Action or `@v3` to track 3.x. npm publication is a separate maintainer step and is intentionally not performed by this release routine.
