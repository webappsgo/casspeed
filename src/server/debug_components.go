package server

import (
	"html/template"
	"net/http"
	"sort"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

func titleCaseGallery(value string) string {
	return cases.Title(language.English).String(value)
}

type componentGalleryItem struct {
	Component string
	State     string
	Size      string
	Label     string
	Markup    template.HTML
}

type componentGalleryPanel struct {
	Theme      string
	Direction  string
	Heading    string
	Components []componentGalleryItem
}

type componentGalleryPageData struct {
	Stylesheets    []string
	Panels         []componentGalleryPanel
	Lang           string
	Direction      string
	Theme          string
	Title          string
	SkipMain       string
	SkipSamples    string
	Eyebrow        string
	Heading        string
	Lead           string
	ThemeLabel     string
	DirectionLabel string
}

var componentGalleryPage = template.Must(template.New("component-gallery").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Direction}}" {{if ne .Theme "auto"}}data-theme="{{.Theme}}"{{end}}>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>{{.Title}}</title>
  {{range .Stylesheets}}<link rel="stylesheet" href="{{.}}">
  {{end}}
</head>
<body class="component-gallery-page">
  <a class="skip-link" href="#main-content">{{.SkipMain}}</a>
  <a class="skip-link" href="#component-gallery">{{.SkipSamples}}</a>
  <main id="main-content" class="component-gallery container container-xl">
    <header class="component-gallery__header">
      <p class="component-gallery__eyebrow">{{.Eyebrow}}</p>
      <h1>{{.Heading}}</h1>
      <p>{{.Lead}}</p>
    </header>
    <div id="component-gallery" class="component-gallery__panels" data-component-gallery>
      {{range .Panels}}
      <section class="component-gallery__panel" data-theme="{{.Theme}}" dir="{{.Direction}}" aria-labelledby="gallery-{{.Theme}}-{{.Direction}}">
        <header class="component-gallery__panel-header">
          <h2 id="gallery-{{.Theme}}-{{.Direction}}">{{.Heading}}</h2>
          <p>{{$.ThemeLabel}}: {{.Theme}} · {{$.DirectionLabel}}: {{.Direction}}</p>
        </header>
        <div class="component-gallery__grid">
          {{range .Components}}
          <article class="component-gallery__example" data-component-example data-component="{{.Component}}" data-state="{{.State}}" data-size="{{.Size}}">
            <p class="component-gallery__label">{{.Label}}</p>
            <div class="component-gallery__sample">{{.Markup}}</div>
          </article>
          {{end}}
        </div>
      </section>
      {{end}}
    </div>
  </main>
</body>
</html>`))

type componentGalleryDefinition struct {
	name     string
	states   []string
	sizes    []string
	variants []string
}

var componentGalleryDefinitions = []componentGalleryDefinition{
	{name: "speed-test", states: []string{"default"}},
	{name: "button", states: []string{"default", "hover", "active", "focus-visible", "disabled", "loading"}, sizes: []string{"sm", "md", "lg", "xl"}, variants: []string{"primary", "secondary", "danger", "ghost", "icon"}},
	{name: "link", states: []string{"default", "hover", "focus-visible", "current-page"}},
	{name: "input", states: []string{"default", "hover", "focus", "invalid", "disabled", "read-only"}, sizes: []string{"sm", "md", "lg"}},
	{name: "select", states: []string{"default", "hover", "focus", "invalid", "disabled", "read-only"}, sizes: []string{"sm", "md", "lg"}},
	{name: "textarea", states: []string{"default", "hover", "focus", "invalid", "disabled", "read-only"}, sizes: []string{"sm", "md", "lg"}},
	{name: "form-group", states: []string{"default", "error", "success"}},
	{name: "toggle", states: []string{"off", "on", "focus", "off-disabled", "on-disabled"}, sizes: []string{"sm", "md", "lg"}},
	{name: "checkbox", states: []string{"off", "on", "focus", "off-disabled", "on-disabled", "indeterminate"}},
	{name: "radio", states: []string{"off", "on", "focus", "off-disabled", "on-disabled"}},
	{name: "tile", states: []string{"default", "hover", "selected", "focus", "disabled"}, sizes: []string{"sm", "md", "lg", "xl"}},
	{name: "badge", states: []string{"ok", "warning", "error", "info", "neutral", "production", "development", "debug"}, sizes: []string{"sm", "md", "lg"}},
	{name: "status", states: []string{"ok", "warning", "error", "info", "neutral"}},
	{name: "alert", states: []string{"info", "success", "warning", "error"}},
	{name: "toast", states: []string{"info", "success", "warning", "error"}},
	{name: "modal", states: []string{"open", "closing", "focus-trapped", "backdrop"}},
	{name: "popover", states: []string{"open", "closing", "focus-trapped", "backdrop"}},
	{name: "table", states: []string{"empty", "one-row", "many-rows", "sorted-column"}, sizes: []string{"sm"}},
	{name: "navigation", states: []string{"default", "hover", "focus-visible", "current-page", "drawer-open", "drawer-closed"}},
	{name: "hub-entry", states: []string{"default", "hover", "focus-visible"}},
	{name: "info-list", states: []string{"default"}},
	{name: "empty-state", states: []string{"default"}, sizes: []string{"lg", "xl"}},
	{name: "site-banner", states: []string{"info", "warning", "error", "success"}},
	{name: "icon", states: []string{"default"}, sizes: []string{"sm", "md", "lg", "xl"}},
	{name: "cookie-banner", states: []string{"essential-only", "preferences-accepted"}},
	{name: "navigation-drawer", states: []string{"open", "closed"}},
	{name: "code-copy", states: []string{"ready", "copied"}},
	{name: "stats-lists", states: []string{"enabled", "disabled"}},
	{name: "admin-shell", states: []string{"default"}},
	{name: "theme-toggle", states: []string{"dark", "light", "auto"}},
	{name: "skip-link", states: []string{"default", "focus-visible"}},
	{name: "check", states: []string{"off", "on", "focus", "off-disabled", "on-disabled", "indeterminate"}},
	{name: "header", states: []string{"default"}},
	{name: "footer", states: []string{"default"}},
	{name: "hub-list", states: []string{"default", "hover", "focus-visible"}},
}

func (s *Server) handleDebugComponents(w http.ResponseWriter, r *http.Request) {
	preferences := s.readPreferenceState(r)
	_, direction := requestLanguage(r)
	catalog, err := i18n.Resolve(preferences.Lang)
	if err == nil {
		preferences.Lang = catalog.Meta.Language
		direction = catalog.Meta.Direction
	}
	panels := make([]componentGalleryPanel, 0, 4)
	for _, theme := range []string{"dark", "light"} {
		for _, direction := range []string{"ltr", "rtl"} {
			themeName := galleryText(catalog, theme, theme)
			directionName := galleryText(catalog, direction, strings.ToUpper(direction))
			panels = append(panels, componentGalleryPanel{
				Theme:      theme,
				Direction:  direction,
				Heading:    themeName + " " + galleryText(catalog, "theme_word", "theme") + ", " + directionName + " " + galleryText(catalog, "direction_word", "direction"),
				Components: componentGalleryItems(theme+"-"+direction, catalog),
			})
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := componentGalleryPage.Execute(w, componentGalleryPageData{
		Stylesheets: []string{
			prefixPagePath(requestPathPrefix(r), "/static/css/common.css"),
			prefixPagePath(requestPathPrefix(r), "/static/css/runtime.css"),
			prefixPagePath(requestPathPrefix(r), "/static/css/public.css"),
			prefixPagePath(requestPathPrefix(r), "/static/css/components.css"),
		},
		Panels: panels, Lang: preferences.Lang, Direction: direction, Theme: preferences.Theme,
		Title:          galleryText(catalog, "title", "Component gallery — CasSpeed"),
		SkipMain:       galleryText(catalog, "skip_main", "Skip to main content"),
		SkipSamples:    galleryText(catalog, "skip_samples", "Skip to component examples"),
		Eyebrow:        galleryText(catalog, "eyebrow", "CasSpeed design system"),
		Heading:        galleryText(catalog, "heading", "Component gallery"),
		Lead:           galleryText(catalog, "lead", "Review shared components, interaction states, and responsive sizes in both themes and directions."),
		ThemeLabel:     galleryText(catalog, "theme_label", "Theme"),
		DirectionLabel: galleryText(catalog, "direction_label", "Direction"),
	}); err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("component gallery render failed: %v\n", err)
		}
	}
}

func galleryText(catalog *i18n.Catalog, key, fallback string) string {
	if catalog == nil {
		return fallback
	}
	return catalog.T("debug_gallery."+key, nil)
}

func componentGalleryItems(idPrefix string, catalog *i18n.Catalog) []componentGalleryItem {
	items := make([]componentGalleryItem, 0, 160)
	for _, definition := range componentGalleryDefinitions {
		sizes := definition.sizes
		if len(sizes) == 0 {
			sizes = []string{"default"}
		}
		variants := definition.variants
		if len(variants) == 0 {
			variants = []string{"default"}
		}
		for _, state := range definition.states {
			for _, size := range sizes {
				for _, variant := range variants {
					markup := localizeGalleryMarkup(componentGalleryMarkup(definition.name, state, size, variant, idPrefix), catalog)
					label := galleryText(catalog, "component_"+definition.name, titleCaseGallery(strings.ReplaceAll(definition.name, "-", " "))) + " · " +
						galleryText(catalog, "state_"+state, titleCaseGallery(strings.ReplaceAll(state, "-", " "))) + " · " +
						galleryText(catalog, "size_"+size, size)
					if variant != "default" {
						label += " · " + galleryText(catalog, "variant_"+variant, titleCaseGallery(variant))
					}
					items = append(items, componentGalleryItem{
						Component: definition.name,
						State:     state,
						Size:      size,
						Label:     label,
						Markup:    template.HTML(markup),
					})
				}
			}
		}
	}
	return items
}

func localizeGalleryMarkup(markup string, catalog *i18n.Catalog) string {
	if catalog == nil {
		return markup
	}
	phrases := map[string]string{
		"Save changes": "save_changes", "Saving": "saving", "Refresh status": "refresh_status",
		"Example value": "example_value", "Healthy": "healthy", "Degraded": "degraded",
		"Enter a valid value.": "valid_value_error", "Use a clear, descriptive value.": "clear_value_help",
		"This value needs attention.": "value_needs_attention", "This value is ready to save.": "value_ready",
		"Display name": "display_name", "Speed test server": "speed_test_server",
		"Shown on shared results.": "shared_results_help", "Enable public sharing": "enable_sharing",
		"Share only results you choose.": "sharing_help", "Select all notification events": "select_all_events",
		"Fiber connection": "fiber_connection", "Service status": "service_status", "Last checked": "last_checked",
		"Just now": "just_now", "Configuration changes were saved.": "configuration_saved",
		"Dismiss notification": "dismiss_notification", "Confirm sharing": "confirm_sharing",
		"This result will be visible to anyone with its link.": "sharing_visibility",
		"Cancel": "cancel", "Create link": "create_link", "More details": "more_details",
		"Only selected result fields are shared.": "sharing_fields_help", "North hall": "north_hall",
		"South hall": "south_hall", "Workshop": "workshop", "No measurements yet.": "no_measurements",
		"Device": "device", "Download": "download", "Ping": "ping", "Example navigation": "example_navigation",
		"About": "about", "Help": "help", "Main navigation": "main_navigation", "CasSpeed": "product_name",
		"Privacy": "privacy", "Help and support": "help_support", "Find setup and account guidance.": "help_description",
		"Review privacy controls.": "privacy_description", "No results yet": "no_results",
		"Run a speed test to see measurements here.": "run_test_help", "Start a speed test": "start_test",
		"Dismiss service notice": "dismiss_notice", "service notice: maintenance is scheduled tonight.": "maintenance_notice",
		"Link copied": "link_copied", "Copy share link": "copy_share_link", "Copied": "copied", "Copy": "copy",
		"Measurements available": "measurements_available", "No saved history": "no_saved_history",
		"Latency": "latency", "Server administration": "server_administration", "Notifications": "notifications",
		"Dashboard": "dashboard", "Settings": "settings", "Administrator console": "admin_console",
		"Skip to main content": "skip_main",
	}
	orderedPhrases := make([]string, 0, len(phrases))
	for phrase := range phrases {
		orderedPhrases = append(orderedPhrases, phrase)
	}
	sort.Slice(orderedPhrases, func(i, j int) bool { return len(orderedPhrases[i]) > len(orderedPhrases[j]) })
	for _, phrase := range orderedPhrases {
		key := phrases[phrase]
		markup = strings.ReplaceAll(markup, phrase, catalog.T("debug_gallery."+key, nil))
	}
	markup = strings.ReplaceAll(markup, "Test Your Speed", catalog.T("home.title", nil))
	markup = strings.ReplaceAll(markup, "Self-hosted, private, no trackers", catalog.T("home.subtitle", nil))
	markup = strings.ReplaceAll(markup, "START", catalog.T("home.start", nil))
	return markup
}

func componentGalleryMarkup(component, state, size, variant, idPrefix string) string {
	id := idPrefix + "-" + component + "-" + state + "-" + size + "-" + variant
	sizeClass := ""
	if size != "md" && size != "default" {
		sizeClass = "-" + size
	}
	switch component {
	case "speed-test":
		return `<div class="speed-test" role="region" aria-label="Internet speed test"><div class="speed-test__heading"><p class="speed-test__title">Test Your Speed</p><p class="speed-test__subtitle">Self-hosted, private, no trackers</p></div><button class="btn btn-primary btn-lg start-btn start-btn--idle" type="button">START</button></div>`
	case "button":
		class := "btn"
		if variant != "default" {
			class += " btn-" + variant
		}
		if sizeClass != "" {
			class += " btn" + sizeClass
		}
		attrs := "type=\"button\""
		text := "Save changes"
		if state == "disabled" {
			attrs += " disabled"
		}
		if state == "loading" {
			attrs += " aria-busy=\"true\""
			text = `<span class="spinner" aria-hidden="true"></span> Saving`
		}
		if state == "focus-visible" || state == "hover" || state == "active" {
			attrs += ` data-gallery-focus="true"`
		}
		if variant == "icon" {
			attrs += ` aria-label="Refresh status"`
			text = `<span class="icon" aria-hidden="true">↻</span>`
		}
		return `<button class="` + class + `" ` + attrs + `>` + text + `</button>`
	case "link":
		attrs := `href="/server/about"`
		if state == "current-page" {
			attrs += ` aria-current="page"`
		}
		if state == "focus-visible" {
			attrs += ` data-gallery-focus="true"`
		}
		return `<a class="nav-link" ` + attrs + `>About CasSpeed</a>`
	case "input", "select", "textarea":
		inputSize := ""
		if size == "sm" || size == "lg" {
			inputSize = " input-" + size
		}
		attrs := `class="input` + inputSize + `" name="sample"`
		if state == "focus" || state == "hover" {
			attrs += ` data-gallery-focus="true"`
		}
		if state == "invalid" {
			attrs += ` aria-invalid="true" aria-describedby="gallery-error-` + id + `"`
		}
		if state == "disabled" {
			attrs += ` disabled`
		}
		if state == "read-only" {
			if component == "select" {
				attrs += ` aria-readonly="true" disabled`
			} else {
				attrs += ` readonly`
			}
		}
		control := `<input ` + attrs + ` value="Example value">`
		if component == "select" {
			control = `<select ` + attrs + `><option value="healthy">Healthy</option><option value="degraded">Degraded</option></select>`
		}
		if component == "textarea" {
			control = `<textarea ` + attrs + ` rows="2">Example value</textarea>`
		}
		errorText := ""
		if state == "invalid" {
			errorText = `<span id="gallery-error-` + id + `" class="form-group-error">Enter a valid value.</span>`
		}
		return `<label class="form-group"><span class="form-group-label">` + titleCaseGallery(component) + ` value</span>` + control + errorText + `</label>`
	case "form-group":
		class := "form-group"
		if state == "error" || state == "success" {
			class += " form-group--" + state
		}
		feedback := "Use a clear, descriptive value."
		if state == "error" {
			feedback = `<span class="form-group-error">This value needs attention.</span>`
		}
		if state == "success" {
			feedback = `<span class="form-group-help">This value is ready to save.</span>`
		}
		return `<label class="` + class + `"><span class="form-group-label">Display name</span><input class="input" value="Speed test server"><span class="form-group-help">Shown on shared results.</span>` + feedback + `</label>`
	case "toggle":
		checked, disabled := state == "on" || state == "on-disabled", state == "off-disabled" || state == "on-disabled"
		checkedAttr, disabledAttr, focusAttr := "", "", ""
		if checked {
			checkedAttr = " checked"
		}
		if disabled {
			disabledAttr = " disabled"
		}
		if state == "focus" {
			focusAttr = ` data-gallery-focus="true"`
		}
		toggleSize := ""
		if size == "sm" || size == "lg" {
			toggleSize = " toggle-" + size
		}
		return `<label class="toggle` + toggleSize + `"` + focusAttr + `><input type="checkbox"` + checkedAttr + disabledAttr + `><span class="toggle-track" aria-hidden="true"><span class="toggle-thumb"></span></span><span class="toggle-label">Enable public sharing</span><span class="toggle-help">Share only results you choose.</span></label>`
	case "checkbox", "radio", "check":
		inputType := "checkbox"
		if component == "radio" {
			inputType = "radio"
		}
		checked, disabled := state == "on" || state == "on-disabled", state == "off-disabled" || state == "on-disabled"
		if state == "indeterminate" {
			return `<span class="check check-indeterminate"><span class="check-box" role="checkbox" aria-checked="mixed" tabindex="0" aria-label="Select all notification events"></span><span class="check-label">Select all notification events</span></span>`
		}
		checkedAttr, disabledAttr, focusAttr := "", "", ""
		if checked {
			checkedAttr = " checked"
		}
		if disabled {
			disabledAttr = " disabled"
		}
		if state == "focus" {
			focusAttr = ` data-gallery-focus="true"`
		}
		return `<label class="check"` + focusAttr + `><input type="` + inputType + `"` + checkedAttr + disabledAttr + `><span class="check-box" aria-hidden="true"></span><span class="check-label">` + titleCaseGallery(component) + ` option</span></label>`
	case "tile":
		checked := state == "selected"
		checkedAttr, disabledAttr, focusAttr := "false", "", ""
		if checked {
			checkedAttr = "true"
		}
		if state == "disabled" {
			disabledAttr = ` aria-disabled="true"`
		}
		if state == "focus" {
			focusAttr = ` data-gallery-focus="true"`
		}
		return `<div class="tile tile` + sizeClass + `" role="radio" aria-checked="` + checkedAttr + `" tabindex="0"` + disabledAttr + focusAttr + `><span class="tile-icon" aria-hidden="true">◉</span><span class="tile-label">Fiber connection</span></div>`
	case "badge":
		status := variant
		if status == "default" {
			status = state
		}
		label := strings.ToUpper(status[:1]) + status[1:]
		class := "badge-" + status
		if status == "ok" {
			class = "badge-ok"
		}
		badgeSize := ""
		if size == "sm" || size == "lg" {
			badgeSize = " badge-" + size
		}
		return `<span class="badge ` + class + badgeSize + `"><span aria-hidden="true">●</span> ` + label + `</span>`
	case "status":
		return `<p class="status status-` + state + `"><span class="status-icon" aria-hidden="true">●</span><span class="status-text">Service ` + state + `</span></p>`
	case "alert":
		return `<div class="alert alert-` + state + `" role="status"><p class="alert-title">` + titleCaseGallery(state) + `</p><p>Configuration changes were saved.</p></div>`
	case "toast":
		return `<div class="toast toast-` + state + `" role="status"><span class="toast-icon" aria-hidden="true">●</span><span class="toast-message">` + titleCaseGallery(state) + ` notification delivered.</span><button class="toast-close" type="button" aria-label="Dismiss notification">×</button></div>`
	case "modal":
		return `<dialog class="modal" open aria-labelledby="gallery-modal-title-` + id + `"><div class="modal-body"><p class="modal-title" id="gallery-modal-title-` + id + `">Confirm sharing</p><p>This result will be visible to anyone with its link.</p></div><div class="modal-actions"><button class="btn btn-secondary" type="button">Cancel</button><button class="btn btn-primary" type="button">Create link</button></div></dialog>`
	case "popover":
		return `<button class="btn btn-secondary" type="button" popovertarget="gallery-popover-` + id + `">More details</button><div id="gallery-popover-` + id + `" popover="manual" open class="popover" aria-label="Sharing details"><p>Only selected result fields are shared.</p></div>`
	case "table":
		rows := `<tr><td>North hall</td><td>142 Mbps</td><td>12 ms</td></tr>`
		if state == "many-rows" {
			rows += `<tr><td>South hall</td><td>98 Mbps</td><td>18 ms</td></tr><tr><td>Workshop</td><td>205 Mbps</td><td>9 ms</td></tr>`
		}
		if state == "empty" {
			rows = `<tr><td colspan="3">No measurements yet.</td></tr>`
		}
		sort := ""
		if state == "sorted-column" {
			sort = ` aria-sort="descending"`
		}
		return `<div class="table-wrapper" tabindex="0"><table class="data-table data-table` + sizeClass + `"><thead><tr><th scope="col"` + sort + `>Device</th><th scope="col">Download</th><th scope="col">Ping</th></tr></thead><tbody>` + rows + `</tbody></table></div>`
	case "navigation":
		current := ""
		if state == "current-page" {
			current = ` aria-current="page"`
		}
		focus := ""
		if state == "focus-visible" {
			focus = ` data-gallery-focus="true"`
		}
		drawer := ""
		if state == "drawer-open" {
			drawer = `<nav class="nav-panel" aria-label="Mobile navigation"><a class="nav-link" href="/server/about">About</a><a class="nav-link" href="/server/help">Help</a></nav>`
		}
		return `<nav class="nav-links" aria-label="Example navigation"><a class="nav-link" href="/server/about"` + current + focus + `>About</a><a class="nav-link" href="/server/help">Help</a></nav>` + drawer
	case "header":
		return `<header class="site-header"><a class="site-header__brand" href="/">CasSpeed</a><nav class="nav-links" aria-label="Main navigation"><a href="/server/help">Help</a></nav></header>`
	case "footer":
		return `<footer class="site-footer"><a href="/server/privacy">Privacy</a><a href="/server/help">Help</a></footer>`
	case "hub-entry":
		return `<ul class="hub-list"><li class="hub-item"><a class="hub-link" href="/server/help"><span class="hub-title">Help and support</span><span class="hub-desc">Find setup and account guidance.</span></a></li></ul>`
	case "hub-list":
		focus := ""
		if state == "focus-visible" {
			focus = ` data-gallery-focus="true"`
		}
		return `<ul class="hub-list"><li class="hub-item"><a class="hub-link" href="/server/help"` + focus + `><span class="hub-title">Help and support</span><span class="hub-desc">Find setup and account guidance.</span></a></li><li class="hub-item"><a class="hub-link" href="/server/privacy"><span class="hub-title">Privacy</span><span class="hub-desc">Review privacy controls.</span></a></li></ul>`
	case "info-list":
		return `<dl class="info-list"><dt class="info-label">Service status</dt><dd class="info-value">Healthy</dd><dt class="info-label">Last checked</dt><dd class="info-value">Just now</dd></dl>`
	case "empty-state":
		return `<section class="empty-state empty-state-` + size + `" aria-label="No results yet"><span class="empty-state-icon" aria-hidden="true">○</span><p class="empty-state-title">No results yet</p><p class="empty-state-message">Run a speed test to see measurements here.</p><button type="button" class="btn btn-primary">Start a speed test</button></section>`
	case "site-banner":
		return `<aside class="site-banner site-banner-` + state + `" role="status"><span class="site-banner-icon" aria-hidden="true">●</span><span class="site-banner-text">` + titleCaseGallery(state) + ` service notice: maintenance is scheduled tonight.</span><button class="site-banner-close" type="button" aria-label="Dismiss service notice">×</button></aside>`
	case "icon":
		iconClass := "icon"
		if size == "sm" || size == "lg" || size == "xl" {
			iconClass += " icon-" + size
		}
		return `<span class="` + iconClass + `" aria-hidden="true">●</span><span>Healthy</span>`
	case "cookie-banner":
		return `<aside class="cookie-banner"><div class="cookie-banner-content"><p class="cookie-message">CasSpeed uses essential cookies to protect your session.</p><div class="cookie-buttons"><a class="policy-link" href="/server/privacy">Privacy details</a><button class="btn btn-primary btn-accept" type="button">Accept preferences</button><button class="btn btn-secondary btn-decline" type="button">Essential only</button></div></div></aside>`
	case "navigation-drawer":
		return `<nav class="nav-panel" aria-label="Mobile navigation"><a class="nav-link" href="/server/about">About</a><a class="nav-link" href="/server/help">Help</a><button class="nav-close" type="button" aria-label="Close navigation">×</button></nav>`
	case "code-copy":
		return `<div class="code-block"><code class="copy-value long-string">https://speed.example.test/s/AB12CD34</code><button class="copy-btn" type="button" data-js-copy data-copy="https://speed.example.test/s/AB12CD34" aria-label="` + map[bool]string{true: "Link copied", false: "Copy share link"}[state == "copied"] + `"><span class="copy-icon" aria-hidden="true">⧉</span><span class="copy-text">` + map[bool]string{true: "Copied", false: "Copy"}[state == "copied"] + `</span></button></div>`
	case "stats-lists":
		return `<ul class="feature-list"><li class="feature-enabled"><span aria-hidden="true">✓</span> Measurements available</li><li class="feature-disabled"><span aria-hidden="true">○</span> No saved history</li></ul><div class="stats-grid"><article class="section-card"><p>Download</p><strong>142 Mbps</strong></article><article class="section-card"><p>Latency</p><strong>12 ms</strong></article></div>`
	case "admin-shell":
		return `<div class="topbar"><span>Server administration</span><button class="notification-bell" type="button" aria-label="Notifications">Notifications</button></div><div class="sidebar"><nav aria-label="Admin sections"><a href="/server/administration">Dashboard</a><a href="/server/administration/settings">Settings</a></nav></div><footer class="admin-footer">Administrator console</footer>`
	case "theme-toggle":
		return `<form class="theme-toggle-form"><button class="theme-button" type="button" aria-label="` + strings.ToUpper(state[:1]) + state[1:] + ` theme">` + strings.ToUpper(state[:1]) + state[1:] + ` theme</button></form>`
	case "skip-link":
		return `<a class="skip-link" href="#main-content">Skip to main content</a>`
	}
	return `<p class="component-gallery__unsupported">This catalog entry has no sample.</p>`
}
