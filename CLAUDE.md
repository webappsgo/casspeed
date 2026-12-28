# Project SPEC

Project: casspeed
Role: Efficient loader for AI.md

⚠️ **THIS FILE IS AUTO-LOADED EVERY CONVERSATION. FOLLOW IT EXACTLY.** ⚠️

Purpose:
- This file is a short loader for the most important rules
- `AI.md` is the full source of truth
- For complete details, read the referenced PARTs in `AI.md`

## FIRST TURN - MANDATORY

On EVERY new conversation or after "context compacted" message:
1. **READ** the relevant `.claude/rules/*.md` for your current task
2. **NEVER** assume or guess - verify against AI.md before implementing
3. **INVENTORY** the whole topic of a change (every term, file name, number and limit, in code, tests, docs, config and `.claude/rules/*.md`) before the first edit; never fix only the place the task names

## Asking Questions

- **Default to continuing work** - do not stop just to ask whether you should continue; if the next step is implied by the spec, the current task, or the current findings, continue
- **Never guess** - if the answer cannot be determined from `AI.md`, `IDEA.md`, the codebase, or repo state **and** the missing information materially changes behavior, scope, or safety, ASK the user
- **Do NOT ask for permission to keep going** - continue until the current task is complete, blocked by a real decision, or the user explicitly asks to pause
- **Question mark = question** - when user ends with `?`, answer/clarify, don't execute
- Use an available question tool for one question at a time with options and a custom answer choice

**Ask only when at least one of these is true:**
1. A required business/product decision is missing
2. Two or more reasonable implementations would produce materially different behavior
3. The action is destructive, irreversible, or impacts production/user data beyond normal safe development work
4. The spec explicitly says to ask or confirm
5. The user explicitly requested a plan, pause, or checkpoint before execution

## Before ANY Code Change

1. Have I read the relevant PART in AI.md? (If no → read it)
2. Does this follow the spec EXACTLY? (If unsure → check spec)
3. Am I guessing or do I KNOW from the spec? (If guessing → read spec)
4. Would this pass the compliance checklist? (AI.md FINAL section)
5. Have I inventoried the WHOLE topic? Grep every term, synonym, file name, number and limit across code, tests, docs, config, i18n, examples, checklists and rule files, read every hit, update every applicable source, then grep again.

**WHEN IN DOUBT: READ THE SPEC. DO NOT GUESS.** A UI detail the spec does not define follows AI.md's UI/UX rules.

## Binary Terminology
- **server** = `casspeed` (main binary, runs as service)
- **client** = `casspeed-cli` (required companion CLI/TUI/GUI)
- **agent** = `casspeed-agent` (optional, runs on remote machines)

## Key Placeholders
- `{project_name}` = `casspeed`
- `{project_org}` = `casapps`
- `{admin_path}` = `administration` (default)

## Account Types (CRITICAL)
- **Server Admin** = manages the app (NOT a privileged OS user)
- **Primary Admin** = first admin, cannot be deleted
- **Regular User** = end-user (PART 34, active because SPEC.md declares it required)
- Server Admins ≠ Regular Users (separate DB tables)

## Cluster vs Managed Nodes (CRITICAL)
- **Cluster Node** = another instance of this app (horizontal scaling)
- **Managed Node** = external resource app controls or monitors
- Most apps only have cluster nodes

## NEVER Do (Top 19) - VIOLATIONS ARE BUGS
1. Store a new bcrypt hash → Use Argon2id; legacy bcrypt hashes are verified, then rehashed
2. Put Dockerfile in root → `docker/Dockerfile`
3. Use CGO → `CGO_ENABLED=0` always
4. Hardcode dev values → Detect at runtime
5. Use external cron → Internal scheduler (PART 19)
6. Store passwords plaintext → Argon2id; tokens use SHA-256
7. Create premium tiers → All features free, no paywalls
8. Use Makefile in CI/CD → Explicit commands only
9. Guess values a command can produce → Run the command; otherwise read spec or ask
10. Skip platforms → Build all 8 (linux/darwin/windows/freebsd × amd64/arm64)
11. Client-side rendering (React/Vue) → Server-side Go templates
12. Add JavaScript for anything HTML5+CSS already does → JS is a last resort (PART 16)
13. Let long strings break mobile → Use word-break CSS
14. Skip validation → Server validates everything
15. Implement without reading spec → Read relevant PART first
16. Modify AI.md → It is read-only; project changes belong in IDEA.md
17. Edit `## Project variables` in IDEA.md without user confirmation
18. Read an image larger than 1000×1000 directly into context → Resize first
19. Use a non-conforming IDEA.md without migration

## ALWAYS Do - NON-NEGOTIABLE
1. Read AI.md before implementing any feature
2. Keep processing server-side; the client displays results
3. Build mobile-first responsive CSS
4. Make every feature work without JavaScript
5. Include Tor hidden service support (`tor.enabled`, default true; needs Tor binary)
6. Include built-in scheduler, GeoIP, metrics, email, backup, and update features
7. Provide the full admin panel with all settings
8. Provide a client binary for all projects
9. Commit through the primary session using `gitcommit --dir {project_dir} all`; subagents never commit

## File Locations
- Config: `{config_dir}/server.yml`
- Data: `{data_dir}/`
- Logs: `{log_dir}/`
- Source: `src/`
- Docker: `docker/`

## Where to Find Details
- AI behavior: `.claude/rules/ai-rules.md` (PART 0, 1, 37)
- Project structure: `.claude/rules/project-rules.md` (PART 2, 3, 4)
- Frontend/WebUI: `.claude/rules/frontend-rules.md` (PART 16, 17)
- Full spec: `AI.md` (source of truth; search by heading, never read it whole)

## Progress
No progress or date-specific state lives here or in AI.md. Track current work and PARTs in `TODO.AI.md` or `PLAN.AI.md`.
