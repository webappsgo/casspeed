# Audit findings

This temporary file tracks findings from the explicit AI.md alignment audit. Remove each item as its implementation and verification complete; delete this file when all findings are resolved.

- [ ] **Public registration and auth cards:** Ensure every card inside shared-shell pages has one labelled heading while preserving form labels and CSRF.
- [ ] **Page conformance suite:** Registered public pages now have HTML shell, skip-link, card, form, table, script/style, link, and breadcrumb checks. Extend coverage to all direct user/auth pages, admin pages, error pages, complete header rules, and structured-data exceptions.
- [ ] **Admin navigation:** Implement the required grouped sections, active-page state, accessible expand/collapse behavior, collapse-all control, icons, and complete registered destinations.
- [ ] **Admin header:** Align brand placement, global search, live status, administrator identity, and logout with the PART 17 header contract.
- [ ] **Admin server pages:** Implement the required maintenance, firewall, allowlist, blocked-IP, and locked-account HTML pages with admin-session authorization and no-JavaScript forms.
- [ ] **Remaining server pages:** Continue checking every public `/server/*` page and user/admin page against the page registry, shared shell, page content sources, and the complete AI.md page list.
