# Docker Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never place a Dockerfile or compose file at repository root; keep Docker assets under docker/.
- Never use prebuilt binaries in the production image or modify the required entrypoint/CMD contract.
- Never run production containers as root, include runtime volumes/secrets/build artifacts, or use unsafe floating service dependencies.
- Never set debug/development mode in production compose or ship compose files that violate the required logging/network/health posture.

## CRITICAL - ALWAYS DO
- Use the specified multi-stage, multi-architecture image, non-root service user, tini, labels, health check, and committed docker/rootfs overlay.
- Keep production, development, and test compose behavior separate; persist runtime data in external volumes.
- Use the Go toolchain image for builds and the specified runtime base for deployable images.
- Implement the distinct All-in-One image, overlay, services, compose, and workflow when required by PART 27.

## KEY RULES
- docker/Dockerfile builds from source; runtime assets and build-time overlays are distinct.
- Compose files stay under `docker/`; development, test, and deployment compose behavior must follow their separate PART 27 contracts.
- OCI labels and multi-arch annotations are supplied by the required workflow build metadata.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PART before making a change.
Review Dockerfile, entrypoint, compose, image labels, health, privileges, volumes, and all deployment variants.

---
For complete details, see AI.md PART 27.
