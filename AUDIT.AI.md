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
- [ ] Complete provider CI after the current restore-seed changes. The primary
  session has since rerun the full E2E suite and local test/lint/build/docs
  gates successfully; provider CI remains unverified.

## AI.md Alignment Findings (2026-12-23)

- [x] PART 34 public reports required the full source IP while the producer
  hashed it and the admin viewer accepted only hashes. The producer, viewer,
  configuration, docs, and locales now use the full address and redact invalid
  values; malformed supported reports return status-only `204`, unsupported
  media returns `415`, invalid methods return `405`, and rate limits return
  `429` with `Retry-After`. Focused verification remains pending.
- [x] PART 33 first-run setup omitted server name/version and token kind, and
  did not distinguish `401` invalid tokens. TUI and inline setup now report
  autodiscovery name/version, token kind on `200`, and an invalid-token error
  on `401`; focused client tests pass.
- [x] PART 10 cluster heartbeat `system_info` used flat CPU, memory, and disk
  fields instead of nested stats. The heartbeat now stores nested stats while
  node details preserve the documented flat API projection and legacy reads;
  focused server tests pass.
- [x] PART 10 startup database failures discarded the migration error. Startup
  now logs the underlying table/statement context while redacting configured
  database credentials; focused startup/log redaction tests pass.
- [x] PART 11 encryption-key rotation staged the key before persisting its
  actor/reason intent and omitted `security.encryption_key_rotated_at` from the
  staged file. The durable intent, timestamp, recovery audit completion, and
  intent cleanup are implemented; focused rotation verification remains
  pending.
- [ ] PART 11 automated breach detection is now wired for brute force,
  credential stuffing, new-country sensitive access, mass export, privilege
  escalation, API abuse, session anomalies, and the required security audit
  events; automated detections persist breach records and queue admin alerts.
  Driver-specific scheduled database integrity checks and typed engine error
  classification are present, with dialect checks in focused tests. Remaining
  audit work: verify no-TOTP step-up and every detector/action against its AI.md
  trigger, plus the primary gate.

The primary session has since passed the full E2E browser suite, Docker
test/lint gate, cross-platform build, and strict MkDocs build for the current
alignment work. Provider CI remains pending; the no-TOTP step-up and every
breach detector/action still require the focused verification listed above.
