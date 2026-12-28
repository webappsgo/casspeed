# Service Rules (PART 24, 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never run the application service as root after startup or silently replace system-service intent with a user service.
- Never invoke sudo/doas/pkexec/UAC or a service manager without the documented privilege detection, consent, and platform flow.
- Never claim support for a manager or lifecycle operation without implementing its exact platform contract.
- Never leave credentials, process handles, temporary resources, or service-owned paths unmanaged during startup/shutdown.

## CRITICAL - ALWAYS DO
- Use a dedicated least-privilege service identity, create/validate owned runtime paths, drop privileges, and verify the drop.
- Generated systemd and OpenRC configs set `HOME` to the resolved data directory and retain it through privilege drop; the service account owns that directory.
- Implement OS-specific install, start, stop, restart, reload, disable, uninstall, and status behavior as specified.
- Distinguish explicitly requested system services from documented user-service fallback; report unsupported operations clearly.
- Handle signals and graceful shutdown, including child processes and scheduler/listener cleanup.

## KEY RULES
- Configuration, listener, database initialization, privilege drop, and overlay startup order is specified and security-sensitive.
- Service support lists differ by operating system; do not infer support from a similar manager.
- The service process remains unprivileged after startup; preserve documented ownership and graceful shutdown for listeners, scheduler jobs, and child processes.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PARTs before making a change.
Trace privilege and ownership from process start through service operation and shutdown on each supported OS.

---
For complete details, see AI.md PART 24, 25.
