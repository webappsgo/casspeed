# Frontend Rules (PART 16, 17)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never replace server-rendered pages with client-side application rendering, client routing, or an unapproved framework/bundler.
- Never require JavaScript for core flows, use inline style/script/event handlers, or create state-changing GET actions.
- Never ship untranslated, inaccessible, nonresponsive controls or generic placeholder About/Help content.
- Never render unsanitized user/config/Markdown content as trusted HTML or omit CSRF on state-changing forms.

## CRITICAL - ALWAYS DO
- Use Go templates, shared page shells, semantic HTML, mobile-first CSS, project theme tokens, and WCAG 2.1 AA behavior.
- Keep every public /server/* page uniform; use the page registry for preferences/help hubs and page metadata.
- Provide no-JavaScript forms, localized labels/errors/status, visible focus, accessible names, and touch-sized controls.
- Render refused page actions directly with the paired API status; keep success actions on the specified redirect flow. The setup-token-only form is exempt from CSRF when no cookie session is involved.
- Implement toast, notification, PWA, theme, navigation, admin, and user experiences to their exact documented behavior.
- Run page conformance across registered pages and error pages, including forms, links, headings, tables, and accessibility.

## KEY RULES
- The admin tree has separate chrome but retains shell landmarks, accessibility, theme, and no-JS requirements.
- Keep the exhaustive HTML page registry separate from the explicit-method HTML action registry; every mutating form is a CSRF-protected POST, except the documented setup-token-only form, and each page/action must appear in its owning route contract.
- Interactive API docs use first-party vendored assets and static startup scripts; do not load tool assets from a CDN.

## QUICK REFERENCE
Check shared shell consistency, security, keyboard/mobile behavior, localization, and no-JS operation.

---
For complete details, see AI.md PART 16, 17.
