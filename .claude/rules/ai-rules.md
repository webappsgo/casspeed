# AI Rules (PART 0, 1)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not guess, skip specification steps, or modify AI.md; resolve behavior from the relevant AI.md section or ask when it is genuinely unclear.
- Do not leave stubs, partial features, generic placeholder pages, or TODO comments in implementation code.
- Read TODO.AI.md and TODO.md before work, identify related PARTs and cross-references, and return from every cross-reference to finish the original section.

## CRITICAL - ALWAYS DO
- Treat AI.md as the read-only implementation authority and IDEA.md as product scope; update IDEA.md when product features change.
- Implement every mandatory section and every activated optional section completely, then verify behavior and documentation against the source sections.
- Track unfinished work in TODO.AI.md, AI.md defects in the designated server template issue list, and never claim completion on a green build alone.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Which file defines implementation rules? | AI.md, read-only | PART 0 |
| Where does progress belong? | TODO.AI.md or PLAN.AI.md, never AI.md | PART 0 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Mandatory PART | Must be implemented for this project type |
| Activated optional PART | Optional feature explicitly enabled by SPEC.md |

## QUICK REFERENCE

Validate one feature at a time against its full PART, tests, docs, and cross-references.

---
For complete details, see AI.md PART 0, 1.
