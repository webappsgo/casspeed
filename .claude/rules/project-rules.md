# Project Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not change the project license, stable internal identifiers, or required directory layout without an explicit specification basis.
- Do not put runtime data, configs, logs, caches, test output, or binaries in the source checkout.
- Do not embed third-party data or assets without checking provenance, license, and required attribution.

## CRITICAL - ALWAYS DO
- Resolve project values from IDEA.md first; preserve stable internal_name and internal_org across ordinary repository renames.
- Keep complete license and third-party attribution records, including required visible attribution on standard pages.
- Put runtime and temporary artifacts under the project-scoped OS temp root and remove only exact task-owned run artifacts.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What supplies project variables? | IDEA.md Project variables | PART 3 |
| Where does runtime data belong? | OS paths under the data directory, outside source | PARTS 3, 4 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Project root | Git root containing AI.md and IDEA.md |
| Stable identifier | internal_name/internal_org stored for on-disk compatibility |

## QUICK REFERENCE

Keep source structure, data provenance, and runtime paths aligned with the project variables.

---
For complete details, see AI.md PART 2, 3, 4.
