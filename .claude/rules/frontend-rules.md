# Frontend Rules (PART 16, 17)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not replace server-rendered pages with client-side application rendering or add an unapproved framework/bundler.
- Do not ship inaccessible, nonresponsive, untranslated controls or placeholder About/Help content.
- Do not create state-changing GET routes or forms without CSRF protection.

## CRITICAL - ALWAYS DO
- Use Go templates, shared shells, mobile-first layouts, semantic HTML, WCAG 2.1 AA behavior, and no-JavaScript fallbacks.
- Render labels, help, errors, status, and actions through translation keys in every supported locale.
- Keep public, user, and admin navigation and page visibility within the exact AI.md shell and route rules.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| How is the web UI rendered? | Server-side Go templates | PART 16 |
| What is the accessibility target? | WCAG 2.1 AA | PART 16 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Public page | Unauthenticated page in the documented public shell |
| Admin page | Authenticated page under /server/{admin_path} |

## QUICK REFERENCE

Check every rendered page at desktop and mobile widths, with keyboard and no-JavaScript flows.

---
For complete details, see AI.md PART 16, 17.
