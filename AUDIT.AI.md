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
