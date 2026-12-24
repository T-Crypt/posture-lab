# 6. Delegated device-code login for tenant testing

Date: 2026-12-23

## Context

Testing the sdg adapter against a real tenant needs credentials without
baking a client secret into the repo, and the operator wanted the data
pipeline (login, fetch, import, replay) proven end to end on live data
with zero client data committed.

## Verified sources (retrieved 2026-12-23)

- OAuth 2.0 device code flow:
  learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code
  (page updated 2025-01-04). Endpoints, polling with `interval`,
  `authorization_pending` / `authorization_declined` /
  `expired_token` handling, Basic-auth client_credentials for the poll.
- Least-privileged delegated scope for `GET /auditLogs/directoryAudits`:
  `AuditLog.Read.All` (directoryaudit-list reference page, updated
  2025-11-03; requires Reports Reader, Security Administrator, or
  Security Reader).
- Client id finding (verified live, not from memory): the Microsoft Graph
  PowerShell default app (615e6e7c-aa11-4402-91a1-6234967405d5) is NOT
  multi-tenant usable for this scope (AADSTS50059 on /common,
  AADSTS700016 on /organizations). The Azure CLI first-party public client
  (04b07795-8d26-4e63-8e57-304136fc7a8f) accepts AuditLog.Read.All against
  /organizations. That is the repo default; `--client-id` overrides.

## Decision

- `sdg.auth.entra`: stdlib-only device code login + read-only Graph fetches
  (directory audits with $filter/$top paging and CA policy collection).
  Tokens are access tokens only, cached at ~/.cache/posture-lab/ (0600,
  outside the repo, never printed). No refresh handling in v0: re-login on
  expiry (~1 h).
- New commands: `sdg entra-login` (interactive, prints code and URL),
  `sdg entra-fetch-audit`, `sdg entra-fetch-ca`.
- Hygiene contract: tenant test data lives in gitignored `.tenant-data/`;
  tests run against injected fakes only; commits contain code and docs,
  never tenant data; reports quote counts and product vocabulary only.
- `Connect-MgGraph` on the operator's Mac stays the human-facing path
  (XCP-Work reference); this module is the headless equivalent.

## Validation against a real tenant (2026-12-23)

One login, four read-only fetches total (3 audit pages + 1 CA collection):

- 2080 directory audit entries over 30 days; adapter mapped 328
  (321 group membership, 7 Conditional Access), passed through 1690
  unmapped activities, skipped 62 failed entries.
- Full replay of 2019 versions (baseline + 2018 events) completed without
  error; final state clean.
- Three real-world findings drove adapter changes (details in adr/0005):
  activity-name casing differs from the docs catalog (matching is now
  case-insensitive), device members appear as Device-typed targets
  (resolution accepts them), and in-history deletes require a simulated
  control-existence set so later updates of a deleted policy become
  creates instead of replay failures.