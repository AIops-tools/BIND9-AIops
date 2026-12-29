# Changelog

## v0.2.4 — 2026-12-29

- Treat failed, truncated, missing or malformed SOA answers as incomplete even when dig exits zero. Match the requested owner and check serial bounds. Expand command and preview coverage.

- Add layered PR/push CI, weekly full/compatibility runs, and full release checks with verified wheel artifacts.

## v0.2.3 — 2026-12-27

- Fixed execution failures and unknown outcomes being returned with a successful MCP envelope. Governance completes on the original result before one SDK conversion; the operation executes once.
- Explicit legacy list/text failure carriers preserve JSON shapes while recording truthful error/unknown audit summaries and avoiding false undo records. Ordinary business lists, nested item errors and literal text remain successful.
- Added direct and actual stdio regressions for outcome flags, audit results, a single durable intent, one execution, success boundaries and raw value compatibility. Authorization, durable-intent enforcement, budgets and undo policy are unchanged.

## v0.2.2 — 2026-11-14

- Clarify DNSSEC, zone diagnosis, query and write tool inputs and outcomes in MCP tool definitions.

## v0.2.1 — 2026-11-08

- Document real BIND 9.20.30 primary/secondary verification, including reload, SOA comparison, retransfer, NOTIFY and failure preflight. No command behavior changed.

## v0.2.0 — 2026-11-05

- Expand to 23 governed MCP/CLI tools covering zone DNSSEC, managed keys, stale answers, running zone config and selected-server queries.
- Add preflighted zone reload, refresh, retransfer, NOTIFY resend and name-specific cache flush with dry-run, explicit unknown outcomes and no fabricated undo.
- Keep DNS query and probe failures explicit; compare serials only when both SOA responses are parseable.
- Add GitHub CI for tests, lint, security scan and build.

## 0.1.0

- Initial local development version; not published.
