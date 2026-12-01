# Docker Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not place the Dockerfile at repository root or ship runtime data inside the image.
- Do not run the app as root or use floating third-party service versions where pinning is required.
- Do not use a build-toolchain image for Go unless AI.md explicitly requires a project-specific image.

## CRITICAL - ALWAYS DO
- Keep runtime Docker assets under docker/, use the specified two-stage image layout, non-root user, tini, labels, and health check.
- Keep test and deployment compose files separate, use project-scoped networks, and store volumes outside source.
- Keep toolchain and runtime image choices separate and follow the language-specific CI exception for Go.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where is the application Dockerfile? | docker/Dockerfile | PART 27 |
| What Go toolchain image is standard? | casjaysdev/go:latest | PARTS 27, 28 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Runtime image | Deployable application image |
| Toolchain image | Isolated build/test environment |

## QUICK REFERENCE

Build and run the image, check its health endpoint, privileges, labels, and persisted data paths.

---
For complete details, see AI.md PART 27.
