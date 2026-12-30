package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/email"
	"github.com/go-chi/chi/v5"
)

type adminEmailTemplate struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

var emailTemplateNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,63}$`)
var emailVariablePattern = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)

var defaultAdminEmailTemplates = map[string]adminEmailTemplate{
	"welcome":              {"Welcome to {app_name}", "Hello {recipient_username},\n\nWelcome to {app_name}.\n\n{app_url}"},
	"password_reset":       {"Password Reset Request - {app_name}", "Hello {recipient_username},\n\nReset your password: {reset_link}\n\nIf you did not request this, ignore this email."},
	"password_reset_admin": {"Password Reset Requested by an Administrator - {app_name}", "Hello {recipient_username},\n\nAn administrator of {app_name} started a password reset for your account. Reset your password using this one-time link: {reset_link}\n\nThe link expires in {expires}. The administrator never sees this link or your new password. If you did not expect this request, you can ignore this email to keep your current password."},
	"email_verify":         {"Verify Your Email - {app_name}", "Hello {recipient_username},\n\nVerify your email: {verify_link}"},
	"login_alert":          {"New Login Detected - {app_name}", "A new login was detected for {recipient_username}.\n\nIP: {ip}\nLocation: {location}\nDevice: {device}\nTime: {timestamp}."},
	"security_alert":       {"Security Alert - {app_name}", "A security event requires your attention.\n\n{details}"},
	"mfa_reminder":         {"Secure Your Account - {app_name}", "Enable multi-factor authentication to secure your account: {setup_link}"},
	"2fa_enabled":          {"Two-Factor Authentication Enabled - {app_name}", "Two-factor authentication was enabled for your account at {timestamp}."},
	"2fa_disabled":         {"Two-Factor Authentication Disabled - {app_name}", "Two-factor authentication was disabled for your account at {timestamp}."},
	"recovery_key_used":    {"Recovery Key Used - {app_name}", "A recovery key was used to access your account at {timestamp}. {remaining_keys} recovery keys remain. If this was not you, contact {admin_email}."},
	"recovery_keys_low":    {"Recovery Keys Running Low - {app_name}", "Only {remaining_keys} recovery keys remain for your account. Generate a replacement set after signing in."},
	"password_changed":     {"Your Password Was Changed - {app_name}", "Your password was changed at {timestamp}. If this was not you, contact {admin_email}."},
	"token_regenerated":    {"API Token Regenerated - {app_name}", "An API token was regenerated for your account at {timestamp}."},
	"backup_complete":      {"Backup Complete - {app_name}", "Backup {filename} completed at {timestamp}. Size: {size}."},
	"backup_failed":        {"Backup Failed - {app_name}", "Backup failed at {timestamp}.\n\n{error}"},
	"ssl_expiring":         {"SSL Certificate Expiring - {app_name}", "The certificate for {domain} expires in {days} days."},
	"ssl_renewed":          {"SSL Certificate Renewed - {app_name}", "The certificate for {domain} was renewed at {timestamp}."},
	"ssl_renewal_failed":   {"SSL Renewal Failed - {app_name}", "Renewal failed for {domain}: {error}"},
	"scheduler_error":      {"Scheduled Task Failed - {app_name}", "Scheduled task {task_name} failed at {timestamp}: {error}"},
	"disk_low":             {"Disk Space Low - {app_name}", "Disk usage for {path} is {used_percent}%; {free_space} remains."},
	"database_error":       {"Database Connection Problem - {app_name}", "A database connection problem occurred: {error}"},
	"startup":              {"{app_name} Started - {app_name}", "{app_name} version {version} started in {mode} mode at {timestamp}."},
	"shutdown":             {"{app_name} Stopped - {app_name}", "{app_name} stopped at {timestamp}. Uptime: {uptime}. Reason: {reason}."},
	"update_available":     {"Update Available - {app_name}", "Version {new_version} is available (current: {current_version}, channel: {channel})."},
	"update_installed":     {"Update Installed - {app_name}", "Updated from {previous_version} to {new_version}."},
	"update_failed":        {"Update Failed - {app_name}", "Update to {version} failed: {error}. The old version is still running."},
	"update_staged":        {"Update Staged - {app_name}", "Version {version} is staged and will apply after restart."},
	"breach_notification": {"Important Security Notice - {app_name}", `IMPORTANT SECURITY NOTICE

This notice was sent to: {recipient_email}
Account: {recipient_username}
From: {app_name} ({fqdn})
Date: {timestamp}
Reference: {breach_id}

We are writing to inform you of a security incident that may have affected your account on {app_name}.

WHAT HAPPENED

{breach_summary}

Date discovered: {breach_date}
Incident type: {breach_type}

WHAT INFORMATION WAS INVOLVED

The following categories of data may have been affected:

{affected_data}

WHAT WE ARE DOING

We take the security of your information seriously. We secured affected systems, launched an investigation, notified relevant authorities as required by law, and enhanced our security measures.

{notification_deadline}

WHAT YOU SHOULD DO

{recommended_actions}

1. Change your password immediately: {app_url}/server/auth/password/forgot
2. Review your account activity: {app_url}/users/security
3. Enable two-factor authentication if not already enabled: {app_url}/users/security/2fa
4. Monitor your accounts for suspicious activity.

CONTACT INFORMATION

Email: {contact_email}
{contact_phone}
{dpo_contact}

Reference this ID in all communications: {breach_id}

{regulatory_notice}

We apologize for any concern or inconvenience. We remain committed to protecting your information.

--
{app_name}
{app_url}`},
	"breach_admin_alert":     {"[{severity}] Security Breach Detected - {app_name}", "A security incident was detected at {timestamp}. Details: {details}. Action required: {action}."},
	"maintenance_entered":    {"Maintenance Started - {app_name}", "The server entered maintenance mode for reason {reason} at {since}. The health endpoint carries recovery guidance."},
	"self_healing_exhausted": {"Operator Action Needed - {app_name}", "Self-healing for reason {reason} reached {attempts} failed attempts since {since}. Recovery needs an operator restart after resolving the cause."},
	"maintenance_recovered":  {"Maintenance Recovered - {app_name}", "The service recovered from maintenance mode.\n\nRecovery cause: {cause}\nRecovery time: {recovered_at}\nStatus: {status}."},
	"test":                   {"Test Email - {app_name}", "This is a test email from {app_name}, sent at {timestamp} to {recipient_email}."},
}

func init() {
	for _, name := range []string{"welcome", "password_reset", "password_reset_admin", "email_verify", "login_alert", "security_alert", "mfa_reminder", "2fa_enabled", "2fa_disabled", "recovery_key_used", "recovery_keys_low", "password_changed", "token_regenerated", "breach_notification"} {
		value := defaultAdminEmailTemplates[name]
		if name != "breach_notification" {
			value.Body += "\n\nRecipient: {recipient_email}"
		}
		defaultAdminEmailTemplates[name] = value
	}
}

var allowedEmailVariables = map[string]bool{
	"app_name": true, "app_url": true, "fqdn": true, "onion_url": true, "onion_address": true,
	"i2p_url": true, "i2p_address": true, "admin_email": true, "recipient_email": true,
	"recipient_username": true, "timestamp": true, "year": true, "reset_link": true,
	"verify_link": true, "expires": true, "ip": true, "location": true, "device": true,
	"details": true, "action": true, "admin_url": true, "breach_id": true, "breach_date": true, "breach_type": true,
	"affected_data": true, "breach_summary": true, "recommended_actions": true, "contact_email": true,
	"contact_phone": true, "dpo_contact": true, "regulatory_notice": true, "notification_deadline": true,
	"setup_link": true, "filename": true, "size": true, "error": true, "domain": true,
	"days": true, "task_name": true, "path": true, "used_percent": true, "free_space": true,
	"version": true, "mode": true, "uptime": true, "reason": true, "since": true,
	"attempts": true, "cause": true, "recovered_at": true, "status": true, "new_version": true,
	"remaining_keys":  true,
	"current_version": true, "previous_version": true, "channel": true, "severity": true,
}

func (s *Server) handleAdminEmailAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		cfg := s.Config.Server.Notifications.Email
		service := s.EmailService
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": service != nil && service.Available(), "smtp": map[string]any{"host": cfg.SMTP.Host, "port": cfg.SMTP.Port, "username": cfg.SMTP.Username, "password_configured": cfg.SMTP.Password != "", "tls": cfg.SMTP.TLS}, "from": cfg.From})
	case http.MethodPatch:
		var patch struct {
			SMTP *struct {
				Host     *string `json:"host"`
				Port     *int    `json:"port"`
				Username *string `json:"username"`
				Password *string `json:"password"`
				TLS      *string `json:"tls"`
			} `json:"smtp"`
			From *struct {
				Name  *string `json:"name"`
				Email *string `json:"email"`
			} `json:"from"`
		}
		if err := decodeEmailJSON(w, r, &patch); err != nil || patch.SMTP == nil && patch.From == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		cfg := &s.Config.Server.Notifications.Email
		if patch.SMTP != nil {
			if patch.SMTP.Host != nil {
				cfg.SMTP.Host = strings.TrimSpace(*patch.SMTP.Host)
			}
			if patch.SMTP.Port != nil {
				cfg.SMTP.Port = *patch.SMTP.Port
			}
			if patch.SMTP.Username != nil {
				cfg.SMTP.Username = *patch.SMTP.Username
			}
			if patch.SMTP.Password != nil {
				cfg.SMTP.Password = *patch.SMTP.Password
			}
			if patch.SMTP.TLS != nil {
				cfg.SMTP.TLS = strings.ToLower(strings.TrimSpace(*patch.SMTP.TLS))
			}
		}
		if patch.From != nil {
			if patch.From.Name != nil {
				cfg.From.Name = *patch.From.Name
			}
			if patch.From.Email != nil {
				cfg.From.Email = strings.TrimSpace(*patch.From.Email)
			}
		}
		if err := validateAdminEmailSettings(cfg.SMTP, cfg.From); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if err := s.Config.Validate(); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.EmailService = serviceFromEmailConfig(cfg.SMTP, cfg.From, s.Config.Server.FQDN)
		s.configMu.Unlock()
		go s.probeEmailTransport()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": s.EmailService != nil && s.EmailService.Available()})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminEmailTestAPI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		To string `json:"to"`
	}
	if err := decodeEmailJSON(w, r, &input); err != nil || !validEmailAddress(input.To) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	s.configMu.RLock()
	service := s.EmailService
	s.configMu.RUnlock()
	if service == nil || !service.Available() {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	content, err := s.loadAdminEmailTemplate("test")
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	values := s.emailSampleData(input.To)
	subject := "[TEST] " + renderAdminEmailText(content.Subject, values)
	body := renderAdminEmailText(content.Body, values)
	if err := service.SendMessage(input.To, "", subject, body); err != nil {
		writeUserJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadGateway)})
		return
	}
	if s.Logger != nil && s.Logger.Audit != nil {
		s.Logger.Audit.Printf("email.test_sent template=test recipient=%s", input.To)
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "to": input.To, "template": "test", "subject": subject})
}

func (s *Server) handleAdminEmailTemplatesAPI(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !emailTemplateNamePattern.MatchString(name) && name != "" {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if name == "" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
			return
		}
		names := make([]string, 0, len(defaultAdminEmailTemplates))
		for templateName := range defaultAdminEmailTemplates {
			names = append(names, templateName)
		}
		sort.Strings(names)
		items := make([]map[string]any, 0, len(names))
		for _, templateName := range names {
			_, err := os.Stat(s.adminEmailTemplatePath(templateName))
			items = append(items, map[string]any{"name": templateName, "custom": err == nil, "default_subject": defaultAdminEmailTemplates[templateName].Subject})
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "templates": items})
		return
	}
	if _, exists := defaultAdminEmailTemplates[name]; !exists {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	switch r.Method {
	case http.MethodGet:
		templateValue, err := s.loadAdminEmailTemplate(name)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		_, statErr := os.Stat(s.adminEmailTemplatePath(name))
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name, "custom": statErr == nil, "template": templateValue})
	case http.MethodPut:
		var value adminEmailTemplate
		if err := decodeEmailJSON(w, r, &value); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if err := validateAdminEmailTemplate(name, value); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		path := s.adminEmailTemplatePath(name)
		if s.ConfigPath == "" {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		data := []byte("Subject: " + value.Subject + "\n---\n" + value.Body + "\n")
		temp, err := os.CreateTemp(filepath.Dir(path), ".email-template-*")
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		tempName := temp.Name()
		if err = temp.Chmod(0600); err == nil {
			_, err = temp.Write(data)
		}
		if err == nil {
			err = temp.Sync()
		}
		closeErr := temp.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(tempName, path)
		}
		if err != nil {
			_ = os.Remove(tempName)
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name, "custom": true, "template": value})
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminEmailTemplateActionAPI(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !emailTemplateNamePattern.MatchString(name) {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if _, exists := defaultAdminEmailTemplates[name]; !exists {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/reset") && r.Method == http.MethodPost:
		if err := os.Remove(s.adminEmailTemplatePath(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name, "custom": false, "template": defaultAdminEmailTemplates[name]})
	case strings.HasSuffix(r.URL.Path, "/preview") && r.Method == http.MethodPost:
		var input struct {
			Template *adminEmailTemplate `json:"template"`
			To       string              `json:"to"`
		}
		if err := decodeEmailJSON(w, r, &input); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		value, err := s.loadAdminEmailTemplate(name)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if input.Template != nil {
			value = *input.Template
			if err := validateAdminEmailTemplate(name, value); err != nil {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
		}
		to := input.To
		if !validEmailAddress(to) {
			to = "user@example.com"
		}
		preview := adminEmailTemplate{Subject: renderAdminEmailText(value.Subject, s.emailSampleData(to)), Body: renderAdminEmailText(value.Body, s.emailSampleData(to))}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name, "preview": preview})
	case strings.HasSuffix(r.URL.Path, "/test") && r.Method == http.MethodPost:
		var input struct {
			To      string  `json:"to"`
			Subject *string `json:"subject"`
			Body    *string `json:"body"`
		}
		if err := decodeEmailJSON(w, r, &input); err != nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		input.To = strings.TrimSpace(input.To)
		if !validEmailAddress(input.To) {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		value, err := s.loadAdminEmailTemplate(name)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if input.Subject != nil {
			value.Subject = *input.Subject
		}
		if input.Body != nil {
			value.Body = *input.Body
		}
		if err := validateAdminEmailTemplate(name, value); err != nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		s.configMu.RLock()
		service := s.EmailService
		s.configMu.RUnlock()
		if service == nil || !service.Available() {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		subject := "[TEST] " + renderAdminEmailText(value.Subject, s.emailSampleData(input.To))
		body := renderAdminEmailText(value.Body, s.emailSampleData(input.To))
		if err := service.SendMessage(input.To, "", subject, body); err != nil {
			writeUserJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadGateway)})
			return
		}
		if s.Logger != nil && s.Logger.Audit != nil {
			s.Logger.Audit.Printf("email.template_test template=%q recipient=%q\\n", name, input.To)
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "sent_to": input.To, "template": name, "subject": subject})
	default:
		w.Header().Set("Allow", "POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func decodeEmailJSON(w http.ResponseWriter, r *http.Request, target any) error {
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("invalid trailing JSON")
	}
	return nil
}

func validateAdminEmailSettings(smtp config.SMTPConfig, from config.EmailFromConfig) error {
	if strings.ContainsAny(smtp.Host+smtp.Username+from.Name, "\r\n") || strings.ContainsAny(smtp.Password, "\r\n") {
		return errors.New("email settings contain invalid line breaks")
	}
	if smtp.Port < 1 || smtp.Port > 65535 {
		return errors.New("SMTP port must be between 1 and 65535")
	}
	if smtp.TLS != "" && smtp.TLS != "auto" && smtp.TLS != "starttls" && smtp.TLS != "tls" && smtp.TLS != "none" {
		return errors.New("SMTP TLS mode must be auto, starttls, tls, or none")
	}
	if from.Email != "" && !validEmailAddress(from.Email) {
		return errors.New("sender email address is invalid")
	}
	return nil
}

func validEmailAddress(value string) bool {
	if strings.ContainsAny(value, "\r\n") {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value
}

func serviceFromEmailConfig(smtp config.SMTPConfig, from config.EmailFromConfig, domain string) *email.Service {
	if from.Email == "" {
		return nil
	}
	return email.NewService(emailConfig(smtp, from, domain))
}

func emailConfig(smtp config.SMTPConfig, from config.EmailFromConfig, domain string) *email.Config {
	return &email.Config{Enabled: true, Host: smtp.Host, Port: smtp.Port, Username: smtp.Username, Password: smtp.Password, From: from.Email, FromName: from.Name, TLS: smtp.TLS, Domain: domain}
}

func (s *Server) adminEmailTemplatePath(name string) string {
	return filepath.Join(filepath.Dir(s.ConfigPath), "template", "email", name+".tmpl")
}

func (s *Server) loadAdminEmailTemplate(name string) (adminEmailTemplate, error) {
	value, ok := defaultAdminEmailTemplates[name]
	if !ok {
		return adminEmailTemplate{}, os.ErrNotExist
	}
	data, err := os.ReadFile(s.adminEmailTemplatePath(name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return value, nil
		}
		return adminEmailTemplate{}, err
	}
	parts := strings.SplitN(string(data), "\n---\n", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "Subject: ") {
		return adminEmailTemplate{}, errors.New("invalid email template format")
	}
	value = adminEmailTemplate{Subject: strings.TrimPrefix(parts[0], "Subject: "), Body: strings.TrimSuffix(parts[1], "\n")}
	if err := validateAdminEmailTemplate(name, value); err != nil {
		return adminEmailTemplate{}, err
	}
	return value, nil
}

func validateAdminEmailTemplate(name string, value adminEmailTemplate) error {
	if strings.TrimSpace(value.Subject) == "" {
		return errors.New("subject cannot be empty")
	}
	if strings.TrimSpace(value.Body) == "" {
		return errors.New("body cannot be empty")
	}
	for _, text := range []string{value.Subject, value.Body} {
		matches := emailVariablePattern.FindAllStringSubmatch(text, -1)
		unmatched := emailVariablePattern.ReplaceAllString(text, "")
		if strings.ContainsAny(unmatched, "{}") {
			return errors.New("invalid template variable syntax")
		}
		for _, match := range matches {
			if !allowedEmailVariables[match[1]] {
				return fmt.Errorf("unknown variable: {%s}", match[1])
			}
		}
	}
	if strings.Contains(name, "password") || name == "email_verify" || name == "welcome" || name == "login_alert" {
		if !strings.Contains(value.Subject+value.Body, "{recipient_email}") {
			return errors.New("account emails must include {recipient_email}")
		}
	}
	if name == "breach_notification" {
		for _, variable := range []string{"app_name", "app_url", "fqdn", "recipient_email", "recipient_username", "timestamp", "breach_id", "breach_date", "breach_type", "affected_data", "breach_summary", "recommended_actions", "contact_email", "contact_phone", "dpo_contact", "regulatory_notice", "notification_deadline"} {
			if !strings.Contains(value.Subject+value.Body, "{"+variable+"}") {
				return fmt.Errorf("breach notification template must include {%s}", variable)
			}
		}
	}
	if strings.ContainsAny(value.Subject, "\r\n") {
		return errors.New("subject cannot contain line breaks")
	}
	return nil
}

func (s *Server) emailSampleData(recipient string) map[string]string {
	s.configMu.RLock()
	serverConfig := s.Config.Server
	s.configMu.RUnlock()
	brand := strings.TrimSpace(serverConfig.Branding.Title)
	if brand == "" {
		brand = "CasSpeed"
	}
	fqdn := strings.TrimSpace(serverConfig.FQDN)
	if fqdn == "" {
		fqdn = "localhost"
	}
	appURL := "https://" + fqdn
	if recipient == "" {
		recipient = "user@example.com"
	}
	now := s.formatEmailTime(context.Background(), "", 0, time.Now())
	return map[string]string{"app_name": brand, "app_url": appURL, "admin_url": appURL + "/server/administration", "fqdn": fqdn, "recipient_email": recipient, "recipient_username": "sampleuser", "timestamp": now, "year": strconv.Itoa(time.Now().Year()), "admin_email": serverConfig.Admin.Email, "reset_link": appURL + "/server/auth/password/reset/sample123", "verify_link": appURL + "/server/auth/verify/sample123", "expires": "24 hours", "ip": "192.168.1.100", "location": "Sample location", "device": "Sample device", "setup_link": appURL + "/users/security/2fa", "details": "Sample details", "action": "Review your account", "filename": "backup.db", "size": "1 MiB", "error": "Sample error", "domain": fqdn, "days": "7", "task_name": "sample_task", "path": "/", "used_percent": "90", "free_space": "1 GiB", "version": "1.0.0", "mode": "production", "uptime": "1 hour", "reason": "database_connection", "since": now, "attempts": "3", "cause": "self_healing", "recovered_at": now, "status": "healthy", "new_version": "1.0.1", "current_version": "1.0.0", "previous_version": "1.0.0", "channel": "stable", "severity": "high", "breach_id": "br_sample", "breach_date": now, "breach_type": "data exposure", "affected_data": "email, profile", "breach_summary": "Sample security incident", "recommended_actions": "Review your account and change your password if needed.", "contact_email": serverConfig.Contact.Security.Email, "contact_phone": "", "dpo_contact": serverConfig.Contact.DPO.Email, "regulatory_notice": "", "notification_deadline": "within the applicable notification deadline"}
}

func renderAdminEmailText(text string, values map[string]string) string {
	return emailVariablePattern.ReplaceAllStringFunc(text, func(match string) string { key := strings.Trim(match, "{}"); return values[key] })
}
