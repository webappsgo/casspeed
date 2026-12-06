# AI.md Alignment Audit

## Findings

The previously reported shared-shell accessibility, layout, localization,
viewport, gallery, and mobile-navigation findings were resolved in the page
conformance work. The full unsharded E2E suite passed on 2026-12-05 after the
runner, Go test, and browser-context deadlines were raised to cover the complete
registered-page matrix. It completed all page, theme, viewport, PWA, account,
and no-JavaScript browser cases without reported failures. An earlier 30-minute
run timed out before the deadline correction.

The themed error-page and isolated E2E rate-limit findings were fixed. Focused
unknown-route E2E coverage passed.

The notification WebSocket gaps identified on 2026-12-05 were implemented:
Bearer API authentication, cookie-session origin checks, the JSON application
protocol, 64 KiB frame limits, five-connection owner caps, required close codes,
heartbeat handling, disconnected polling, and API/admin documentation. Focused
user/admin WebSocket tests and the primary Docker test gate passed.

## Verification

- `make test` through the test/lint gate passed, including Go tests, vet,
  Staticcheck, govulncheck, ShellCheck, shfmt, coverage, binary smoke tests, and
  API smoke tests.
- `make test INCUS_ONLY=1 DOCKER_TIMEOUT=1800` through the test/lint gate passed
  for systemd and OpenRC, including Tor missing-binary handling, I2P behavior,
  service lifecycle, and boot persistence.
- The non-matrix E2E tests passed through the test/lint gate.
- `CASSPEED_E2E_TIMEOUT=4200 make test E2E_ONLY=1 DOCKER_TIMEOUT=4200` passed
  the full unsharded E2E suite in 3003.714 seconds, including the registered-page
  matrix after the notification JavaScript changes.
- `golangci-lint run ./...` passed in Docker with zero issues.
- Strict MkDocs build passed.

## Remaining work

`TODO.AI.md` tracks unfinished implementation and verification work from the
current AI.md alignment. This audit records only findings and verification
state; it is not a substitute for that project backlog.

## Documentation Findings (2026-12-06)

- [x] `docs/admin.md` documents web protocol controls, generated outputs,
  operator overrides, and their API routes.
- [x] `docs/configuration.md` distinguishes generated public endpoints from
  arbitrary `.well-known` switches and documents security.txt inputs.
- [x] `docs/security.md` covers local authentication, OIDC/LDAP/SAML,
  first-login confirmation, and SAML metadata, ACS/SLO, and certificates.
- [x] `docs/integrations.md` documents provider scopes and mappings,
  prerequisites, and supported user/admin sign-in flows.
- [x] `IDEA.md` has a `### Page routes` inventory for agent pages and actions.
- [x] The Tor restart API and browser routes use the configurable
  `{admin_path}` placeholder.
- [x] `docs/index.md` lists personalized preferences separately from public
  information pages.
- [ ] Re-run the complete verification matrix after the current restore-seed
  changes. The 2026-12-05 test results above are historical until then.
