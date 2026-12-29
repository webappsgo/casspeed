package server

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

type complianceControlDefinition struct {
	Standard string
	Label    string
	Kind     string
	Detail   string
}

var casspeedComplianceControls = []complianceControlDefinition{
	{Standard: "gdpr", Label: "Cookie consent", Kind: "server", Detail: "the consent banner; nothing non-essential runs before the visitor accepts"},
	{Standard: "gdpr", Label: "Data export", Kind: "server", Detail: "`/users/data/export` endpoint enabled"},
	{Standard: "gdpr", Label: "Data deletion", Kind: "server", Detail: "`/users/data/delete` endpoint enabled"},
	{Standard: "gdpr", Label: "Consent tracking", Kind: "server", Detail: "every consent change is logged as `compliance.consent_updated`; consent itself lives in the visitor's `cookie_consent` cookie"},
	{Standard: "gdpr", Label: "Data residency", Kind: "operator", Detail: "Configurable allowed regions (the server has no feature for it)"},
	{Standard: "gdpr", Label: "Privacy policy", Kind: "server", Detail: "the `/server/privacy` page"},
	{Standard: "gdpr", Label: "DPO contact", Kind: "server", Detail: "`contact.dpo.*`, shown on `/server/dpo` and in the privacy policy"},
	{Standard: "gdpr", Label: "Breach notification", Kind: "server_operator", Detail: "72-hour automated alert system; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's"},
	{Standard: "hipaa", Label: "PHI encryption", Kind: "server", Detail: "sensitive fields are encrypted at rest as an `enc:v1:` value (AES-256-GCM under `security.encryption_key`, PART 11 \"Encryption at rest\"); there are no per-record keys"},
	{Standard: "hipaa", Label: "Audit trail", Kind: "server", Detail: "the tamper-evident audit log; the strictest enabled standard sets the minimum retention (6 years with HIPAA)"},
	{Standard: "hipaa", Label: "Access controls", Kind: "server", Detail: "Role-based with minimum necessary access"},
	{Standard: "hipaa", Label: "Session timeout", Kind: "server", Detail: "15 minutes maximum idle"},
	{Standard: "hipaa", Label: "MFA", Kind: "server", Detail: "Required for all users"},
	{Standard: "hipaa", Label: "BAA tracking", Kind: "operator", Detail: "Business Associate Agreements logged (the server has no feature for it)"},
	{Standard: "hipaa", Label: "Breach notification", Kind: "server_operator", Detail: "60-day notification system; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's"},
	{Standard: "soc2", Label: "Change management", Kind: "operator", Detail: "All config changes require approval workflow (the server has no feature for it)"},
	{Standard: "soc2", Label: "Access reviews", Kind: "operator", Detail: "Quarterly access review reminders (the server has no feature for it)"},
	{Standard: "soc2", Label: "Vulnerability management", Kind: "server", Detail: "the `cve_update` task keeps the CVE and Trivy data current; acting on findings is the operator's"},
	{Standard: "soc2", Label: "Incident response", Kind: "operator", Detail: "Defined escalation paths (the server has no feature for it)"},
	{Standard: "soc2", Label: "Vendor management", Kind: "operator", Detail: "Third-party risk tracking (the server has no feature for it)"},
	{Standard: "soc2", Label: "Availability monitoring", Kind: "server", Detail: "`/server/healthz` and `/server/metrics`; SLA targets and their tracking are the operator's"},
	{Standard: "pci_dss", Label: "Cardholder data", Kind: "server", Detail: "never stored and never logged: the product handles no card data"},
	{Standard: "pci_dss", Label: "Network segmentation", Kind: "operator", Detail: "Cardholder environment isolated (the server has no feature for it)"},
	{Standard: "pci_dss", Label: "Password policy", Kind: "server", Detail: "12+ chars, complexity, 90-day rotation"},
	{Standard: "pci_dss", Label: "Session timeout", Kind: "server", Detail: "15 minutes maximum"},
	{Standard: "pci_dss", Label: "Audit logging", Kind: "server", Detail: "the tamper-evident audit log (retention from the matrix)"},
	{Standard: "pci_dss", Label: "Vulnerability scanning", Kind: "operator", Detail: "Quarterly scans required (the server has no feature for it)"},
	{Standard: "pci_dss", Label: "Penetration testing", Kind: "operator", Detail: "Annual requirement tracking (the server has no feature for it)"},
	{Standard: "ccpa", Label: "Data disclosure", Kind: "server", Detail: "`/users/data/export` - what data is collected (we do not sell data)"},
	{Standard: "ccpa", Label: "Opt-out of sale", Kind: "server", Detail: "Dynamic: if `privacy.data.sold=false` shows the \"we do not sell\" notice and no opt-out control; if `privacy.data.sold=true` shows the opt-out toggle (the only case in which the control exists)"},
	{Standard: "ccpa", Label: "Right to delete", Kind: "server", Detail: "`/users/data/delete` endpoint enabled"},
	{Standard: "ccpa", Label: "Non-discrimination", Kind: "operator", Detail: "Cannot deny service for exercising rights (the server has no feature for it)"},
	{Standard: "ccpa", Label: "Privacy notice", Kind: "server", Detail: "Dynamic based on `privacy.data.sold` setting"},
	{Standard: "ccpa", Label: "Verification", Kind: "server", Detail: "Identity verification before data requests"},
	{Standard: "ccpa", Label: "Response time", Kind: "operator", Detail: "45 days to fulfill requests (90 with extension) (the server has no feature for it)"},
	{Standard: "iso27001", Label: "Risk assessment", Kind: "operator", Detail: "Documented risk register required (the server has no feature for it)"},
	{Standard: "iso27001", Label: "Asset inventory", Kind: "operator", Detail: "All data assets tracked (the server has no feature for it)"},
	{Standard: "iso27001", Label: "Access control", Kind: "server", Detail: "Role-based, principle of least privilege"},
	{Standard: "iso27001", Label: "Cryptography", Kind: "server", Detail: "AES-256-GCM at rest, TLS in transit, SHA-256 token hashes"},
	{Standard: "iso27001", Label: "Physical security", Kind: "not_applicable", Detail: "N/A (cloud-native, document controls)"},
	{Standard: "iso27001", Label: "Operations security", Kind: "operator", Detail: "Change management, capacity planning (the server has no feature for it)"},
	{Standard: "iso27001", Label: "Incident management", Kind: "operator", Detail: "Defined response procedures (the server has no feature for it)"},
	{Standard: "iso27001", Label: "Business continuity", Kind: "server", Detail: "`--maintenance backup` and `restore`, plus the scheduled backups"},
	{Standard: "iso27001", Label: "Audit logging", Kind: "server", Detail: "the tamper-evident audit log; the strictest enabled standard sets the retention (3 years with ISO27001)"},
	{Standard: "fedramp", Label: "Authorization level", Kind: "operator", Detail: "Low/Moderate/High impact configurable (the server has no feature for it)"},
	{Standard: "fedramp", Label: "Continuous monitoring", Kind: "operator", Detail: "Automated security scanning (the server has no feature for it)"},
	{Standard: "fedramp", Label: "FIPS 140-2", Kind: "operator", Detail: "Cryptographic module compliance (the server has no feature for it)"},
	{Standard: "fedramp", Label: "Data residency", Kind: "operator", Detail: "US-only data centers required (the server has no feature for it)"},
	{Standard: "fedramp", Label: "Personnel security", Kind: "operator", Detail: "Background check tracking (the server has no feature for it)"},
	{Standard: "fedramp", Label: "Incident response", Kind: "operator", Detail: "US-CERT notification procedures (the server has no feature for it)"},
	{Standard: "fedramp", Label: "Vulnerability scanning", Kind: "operator", Detail: "Monthly automated scans (the server has no feature for it)"},
	{Standard: "fedramp", Label: "Penetration testing", Kind: "operator", Detail: "Annual third-party testing (the server has no feature for it)"},
	{Standard: "fedramp", Label: "POA&M tracking", Kind: "operator", Detail: "Plan of Action & Milestones dashboard (the server has no feature for it)"},
	{Standard: "lgpd", Label: "Legal basis", Kind: "operator", Detail: "Consent or legitimate interest tracking (the server has no feature for it)"},
	{Standard: "lgpd", Label: "Data subject rights", Kind: "server", Detail: "access and portability through `data export`, deletion through `data delete`; correction is the owner editing their own resources"},
	{Standard: "lgpd", Label: "DPO requirement", Kind: "server", Detail: "`contact.dpo.*`, shown on `/server/dpo`"},
	{Standard: "lgpd", Label: "International transfer", Kind: "operator", Detail: "Adequacy or safeguards required (the server has no feature for it)"},
	{Standard: "lgpd", Label: "Breach notification", Kind: "server_operator", Detail: "ANPD notification within reasonable time; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's"},
	{Standard: "lgpd", Label: "Privacy notice", Kind: "server", Detail: "the `/server/privacy` page, localized by the i18n rules"},
	{Standard: "lgpd", Label: "Consent", Kind: "server", Detail: "granular categories in the consent banner"},
	{Standard: "lgpd", Label: "Children's data", Kind: "operator", Detail: "Parental consent for under 18 (the server has no feature for it)"},
	{Standard: "pipeda", Label: "Consent", Kind: "server", Detail: "the consent banner, opt-in for everything non-essential"},
	{Standard: "pipeda", Label: "Purpose limitation", Kind: "operator", Detail: "Data used only for stated purposes (the server has no feature for it)"},
	{Standard: "pipeda", Label: "Access rights", Kind: "server", Detail: "`data export`"},
	{Standard: "pipeda", Label: "Accuracy", Kind: "server", Detail: "owners edit or delete their own resources with their token"},
	{Standard: "pipeda", Label: "Retention limits", Kind: "server", Detail: "the retention periods in the privacy text and the cleanup tasks (`token_cleanup`, `security_cleanup`)"},
	{Standard: "pipeda", Label: "Safeguards", Kind: "server", Detail: "encryption at rest and in transit, hashed tokens, the audit log"},
	{Standard: "pipeda", Label: "Openness", Kind: "server", Detail: "the public `/server/privacy` page"},
	{Standard: "pipeda", Label: "Accountability", Kind: "operator", Detail: "Designated privacy officer (the server has no feature for it)"},
	{Standard: "pipeda", Label: "Breach notification", Kind: "server_operator", Detail: "OPC notification for significant breaches; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's"},
	{Standard: "appi", Label: "Purpose specification", Kind: "operator", Detail: "Clear purpose before collection (the server has no feature for it)"},
	{Standard: "appi", Label: "Use limitation", Kind: "operator", Detail: "No use beyond specified purpose (the server has no feature for it)"},
	{Standard: "appi", Label: "Proper acquisition", Kind: "operator", Detail: "No deceptive collection practices (the server has no feature for it)"},
	{Standard: "appi", Label: "Accuracy", Kind: "operator", Detail: "Keep data accurate and up-to-date (the server has no feature for it)"},
	{Standard: "appi", Label: "Security control", Kind: "server", Detail: "encryption at rest and in transit, hashed tokens, the audit log"},
	{Standard: "appi", Label: "Third-party oversight", Kind: "operator", Detail: "Supervise data handling by processors (the server has no feature for it)"},
	{Standard: "appi", Label: "Disclosure restrictions", Kind: "server", Detail: "analytics and any third-party sharing only after the visitor accepts"},
	{Standard: "appi", Label: "Cross-border transfer", Kind: "operator", Detail: "Consent or equivalent protection required (the server has no feature for it)"},
	{Standard: "appi", Label: "Breach notification", Kind: "server_operator", Detail: "PPC and affected individuals notified; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's"},
	{Standard: "pdpa", Label: "Consent", Kind: "server", Detail: "the consent banner, opt-in for everything non-essential"},
	{Standard: "pdpa", Label: "Purpose limitation", Kind: "operator", Detail: "Data used only for notified purposes (the server has no feature for it)"},
	{Standard: "pdpa", Label: "Notification", Kind: "server", Detail: "the consent banner and the privacy page state the purposes"},
	{Standard: "pdpa", Label: "Access and correction", Kind: "server", Detail: "`data export`; owners edit their own resources"},
	{Standard: "pdpa", Label: "Accuracy", Kind: "operator", Detail: "Reasonable efforts to ensure accuracy (the server has no feature for it)"},
	{Standard: "pdpa", Label: "Protection", Kind: "server", Detail: "encryption at rest and in transit, hashed tokens, the audit log"},
	{Standard: "pdpa", Label: "Retention limitation", Kind: "server", Detail: "the cleanup tasks and owner deletion"},
	{Standard: "pdpa", Label: "Transfer limitation", Kind: "operator", Detail: "Adequate protection for overseas transfers (the server has no feature for it)"},
	{Standard: "pdpa", Label: "DPO requirement", Kind: "operator", Detail: "Data Protection Officer for certain orgs (the server has no feature for it)"},
	{Standard: "pdpa", Label: "Breach notification", Kind: "server_operator", Detail: "PDPC notification within 3 days; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's"},
}

type complianceControlAssessment struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"`
}

type complianceScore struct {
	Score       *int                          `json:"score"`
	Pass        int                           `json:"pass"`
	Partial     int                           `json:"partial"`
	Fail        int                           `json:"fail"`
	NotAssessed int                           `json:"not_assessed"`
	Controls    []complianceControlAssessment `json:"-"`
}

type complianceFinding struct {
	ID             string `json:"-"`
	ControlID      string `json:"control_id"`
	Standard       string `json:"standard"`
	Requirement    string `json:"requirement"`
	Status         string `json:"status"`
	Severity       string `json:"severity"`
	EvidenceSource string `json:"evidence_source"`
	Evidence       string `json:"evidence"`
	Remediation    string `json:"remediation"`
}

var complianceRoutePattern = regexp.MustCompile("/(?:server|users)/[A-Za-z0-9_/{}/.-]+")
var complianceEvidenceSourcePattern = regexp.MustCompile("`([^`]+)`")
var complianceSectionSourcePattern = regexp.MustCompile(`PART [0-9]+ "([^"]+)"`)

func complianceControlID(standard, label string) string {
	var normalized strings.Builder
	separator := false
	for _, char := range strings.ToLower(label) {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' {
			normalized.WriteRune(char)
			separator = false
		} else if !separator && normalized.Len() > 0 {
			normalized.WriteByte('-')
			separator = true
		}
	}
	return standard + "/" + strings.Trim(normalized.String(), "-")
}

func (s *Server) complianceAssessment(standards []complianceStandard) (map[string]complianceScore, []complianceFinding) {
	scores := make(map[string]complianceScore, len(standards))
	findings := make([]complianceFinding, 0)
	for _, standard := range standards {
		if !standard.Enabled {
			scores[standard.ID] = complianceScore{Controls: []complianceControlAssessment{}}
			continue
		}
		controls := make([]complianceControlAssessment, 0)
		passed, partial, failed, notAssessed := 0, 0, 0, 0
		for _, definition := range casspeedComplianceControls {
			if definition.Standard != standard.ID {
				continue
			}
			controlID := complianceControlID(standard.ID, definition.Label)
			if definition.Kind == "operator" || definition.Kind == "not_applicable" {
				controls = append(controls, complianceControlAssessment{ID: controlID, Label: definition.Label, Status: definition.Kind})
				continue
			}
			status, evidence := s.assessComplianceControl(definition)
			controls = append(controls, complianceControlAssessment{ID: controlID, Label: definition.Label, Status: status})
			switch status {
			case "pass":
				passed++
			case "partial":
				partial++
			case "fail":
				failed++
			case "not_assessed":
				notAssessed++
			}
			if status != "partial" && status != "fail" {
				continue
			}
			severity := "medium"
			if status == "fail" {
				severity = "high"
			}
			evidenceSource := complianceEvidenceSource(definition.Detail)
			findings = append(findings, complianceFinding{ID: controlID, ControlID: controlID, Standard: standard.ID, Requirement: definition.Label, Status: status, Severity: severity, EvidenceSource: evidenceSource, Evidence: evidence, Remediation: "Provide " + definition.Label + ": " + definition.Detail})
		}
		scores[standard.ID] = complianceScore{Score: roundedComplianceScore(passed, partial, failed), Pass: passed, Partial: partial, Fail: failed, NotAssessed: notAssessed, Controls: controls}
	}
	severityOrder := map[string]int{"high": 0, "medium": 1}
	sort.Slice(findings, func(i, j int) bool {
		if severityOrder[findings[i].Severity] != severityOrder[findings[j].Severity] {
			return severityOrder[findings[i].Severity] < severityOrder[findings[j].Severity]
		}
		return findings[i].ID < findings[j].ID
	})
	return scores, findings
}

func complianceEvidenceSource(detail string) string {
	if source := complianceEvidenceSourcePattern.FindStringSubmatch(detail); len(source) == 2 {
		return source[1]
	}
	if strings.Contains(detail, "Breach Management") {
		return "Breach Management"
	}
	if section := complianceSectionSourcePattern.FindStringSubmatch(detail); len(section) == 2 {
		return section[1]
	}
	return "Compliance-Specific Behaviors"
}

func roundedComplianceScore(passed, partial, failed int) *int {
	denominator := passed + partial + failed
	if denominator == 0 {
		return nil
	}
	value := (100*(2*passed+partial) + denominator) / (2 * denominator)
	return &value
}

func (s *Server) assessComplianceControl(control complianceControlDefinition) (string, string) {
	switch control.Label {
	case "DPO contact", "DPO requirement":
		if s.Config == nil || strings.TrimSpace(s.Config.Server.Contact.DPO.Email) == "" {
			return "fail", "contact.dpo.email: unavailable"
		}
		if !s.complianceRoutesPresent([]string{"/server/dpo", "/server/privacy"}) {
			return "fail", "contact.dpo.email: configured; DPO or privacy page route absent"
		}
		return "pass", "contact.dpo.email: configured; DPO and privacy page routes present"
	case "Privacy notice":
		if s.Config == nil {
			return "fail", "privacy.data.sold: unavailable"
		}
		if !s.complianceRoutePresent("/server/privacy") {
			return "fail", "server/privacy: absent"
		}
		return "pass", "privacy.data.sold: configured; server/privacy: present"
	case "Opt-out of sale":
		if s.Config == nil {
			return "fail", "privacy.data.sold: unavailable"
		}
		if s.Config.Server.Privacy.Data.Sold {
			if !s.complianceRouteMethodPresent(http.MethodPost, "/server/ccpa") {
				return "fail", "privacy.data.sold=true; server/ccpa: absent"
			}
			return "pass", "privacy.data.sold=true; server/ccpa: present"
		}
		return "pass", "privacy.data.sold=false; no-sale notice is configured and opt-out control is hidden"
	case "Breach notification":
		return s.assessBreachNotificationControl()
	}
	if routes := complianceRoutePattern.FindAllString(control.Detail, -1); len(routes) > 0 {
		routes = normalizedUnique(routes)
		if !s.complianceRoutesPresent(routes) {
			for _, route := range routes {
				if !s.complianceRoutePresent(route) {
					return "fail", "route " + route + ": absent"
				}
			}
		}
		return "pass", "routes " + strings.Join(routes, ",") + ": present"
	}
	switch control.Label {
	case "PHI encryption", "Cryptography", "Safeguards", "Security control", "Protection":
		if len(s.currentEncryptionKey()) == 32 {
			return "partial", "server.security.encryption_key: configured"
		}
		return "fail", "server.security.encryption_key: unavailable"
	case "Audit trail", "Audit logging":
		if s.Logger != nil && s.Logger.Audit != nil {
			return "partial", "audit_log: available"
		}
		return "fail", "audit_log: unavailable"
	case "MFA":
		if s.Config != nil && s.Config.Server.Users.Auth.Require2FA {
			return "pass", "security.users.auth.require_2fa: enabled"
		}
		return "fail", "security.users.auth.require_2fa: disabled"
	case "Session timeout":
		if s.Config == nil {
			return "fail", "server.session.*.idle_timeout: unavailable"
		}
		for _, timeout := range []string{s.Config.Server.Session.User.IdleTimeout, s.Config.Server.Session.Admin.IdleTimeout} {
			duration, err := time.ParseDuration(timeout)
			if err != nil || duration > 15*time.Minute {
				return "fail", "server.session.*.idle_timeout: invalid or over limit"
			}
		}
		return "pass", "server.session.*.idle_timeout: within limit"
	case "Password policy":
		if s.Config != nil {
			auth := s.Config.Server.Users.Auth
			if auth.PasswordMinLength >= 12 && auth.PasswordRequireUppercase && auth.PasswordRequireNumber && auth.PasswordRequireSpecial {
				return "partial", "security.users.auth.password_policy: configured; rotation requirement not assessed"
			}
		}
		return "fail", "security.users.auth.password_policy: does not meet requirement"
	}
	return "not_assessed", "no runtime check is defined for this control"
}

func (s *Server) assessBreachNotificationControl() (string, string) {
	if s == nil || s.Store == nil {
		return "fail", "Breach Management: server database unavailable"
	}
	if _, ok := s.Store.(store.ComplianceDatabaseStore); !ok {
		return "fail", "Breach Management: database persistence unavailable"
	}
	if _, ok := s.Store.(store.BreachNotificationStore); !ok {
		return "fail", "Breach Management: notification queue unavailable"
	}
	if _, ok := s.Store.(store.UserLifecycleStore); !ok {
		return "fail", "Breach Management: affected-user lookup unavailable"
	}
	if _, ok := s.Store.(store.AdminDirectoryStore); !ok {
		return "fail", "Breach Management: administrator lookup unavailable"
	}
	if _, ok := s.Store.(store.AdminNotificationStore); !ok {
		return "fail", "Breach Management: administrator alerts unavailable"
	}
	if s.Logger == nil || s.Logger.Audit == nil {
		return "fail", "Breach Management: audit log unavailable"
	}
	if s.EmailService == nil || !s.EmailService.Available() {
		return "fail", "Breach Management: affected-user email delivery unavailable"
	}
	adminPage := "/server/" + configuredAdminPath(s.Config) + "/compliance/breaches"
	adminAPI := configuredAdminAPIPath(s.Config) + "/compliance/breaches"
	if !s.complianceRoutesPresent([]string{adminPage, adminAPI}) {
		return "fail", "Breach Management: operator page or API route unavailable"
	}
	return "partial", "Breach Management: persisted records, lifecycle, audit, operator alerts, and affected-user email delivery available; regulator notification remains the operator's responsibility"
}

func (s *Server) complianceRoutePresent(route string) bool {
	if strings.HasPrefix(route, "/api/") {
		_, path, found := strings.Cut(strings.TrimPrefix(route, "/api/"), "/")
		if found {
			route = "/" + path
		}
	}
	for _, registered := range s.openapiRouteInventory() {
		registeredPath := strings.TrimPrefix(registered.Path, internalAPIBasePath)
		if registeredPathMatches(registeredPath, route) {
			return true
		}
	}
	for _, registered := range s.PageRegistry() {
		if registered.Path != "" && registeredPathMatches(registered.Path, route) {
			return true
		}
	}
	return false
}

func (s *Server) complianceRoutesPresent(routes []string) bool {
	for _, route := range routes {
		if !s.complianceRoutePresent(route) {
			return false
		}
	}
	return true
}

func (s *Server) complianceRouteMethodPresent(method, route string) bool {
	if s == nil {
		return false
	}
	s.routeMu.RLock()
	registry := s.routeRegistry
	s.routeMu.RUnlock()
	if registry == nil {
		return false
	}
	_, exists := registry.Match(method, route)
	return exists
}
