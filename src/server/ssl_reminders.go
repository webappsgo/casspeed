package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

var sslReminderMu sync.Mutex

type sslExpiryCertificate struct {
	certificate *x509.Certificate
	fingerprint string
}

type sslReminderAdmins interface {
	store.AdminDirectoryStore
	store.AdminNotificationStore
	GetAdminByID(context.Context, int) (*model.Admin, error)
}

// runSSLCertificateExpiryReminders checks managed and configured certificates and emits one current-rung reminder.
func (s *Server) runSSLCertificateExpiryReminders(ctx context.Context) error {
	if s == nil || s.Config == nil || s.SchedulerStore == nil {
		return errors.New("SSL reminder dependencies are unavailable")
	}
	admins, ok := s.Store.(sslReminderAdmins)
	if !ok {
		return errors.New("administrator notification storage is unavailable")
	}
	certificates, err := s.sslExpiryCertificates()
	if err != nil {
		return err
	}
	sslReminderMu.Lock()
	defer sslReminderMu.Unlock()
	fingerprints := make([]string, 0, len(certificates))
	for _, item := range certificates {
		fingerprints = append(fingerprints, item.fingerprint)
	}
	if err := s.SchedulerStore.PruneSSLCertificateReminders(ctx, fingerprints); err != nil {
		return fmt.Errorf("prune stale SSL certificate reminder state: %w", err)
	}
	if len(certificates) == 0 {
		return nil
	}
	now := time.Now().UTC()
	for _, item := range certificates {
		days := int(item.certificate.NotAfter.Sub(now).Hours() / 24)
		if days < 0 {
			continue
		}
		rung := sslReminderRung(days)
		if rung == 0 {
			continue
		}
		domain := certificateFQDN(item.certificate)
		subject := "SSL certificate expiry reminder"
		body := fmt.Sprintf("TLS certificate for %s expires in %d days. Review the server SSL settings.", domain, days)
		entries, err := s.prepareWebhookEntries("admin", "ssl_expiring", subject, body, "warning", "")
		if err != nil {
			return err
		}
		sent, err := s.SchedulerStore.MarkSSLCertificateReminderWithWebhook(ctx, item.fingerprint, rung, now, entries)
		if err != nil {
			return err
		}
		if !sent {
			continue
		}
		if err := s.deliverSSLExpiryReminder(ctx, admins, item.certificate, days, rung, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) runScheduledSSLRenewalAndReminders(ctx context.Context) error {
	if err := s.runSSLCertificateExpiryReminders(ctx); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("SSL certificate expiry reminder check failed: %v", err)
	}
	return s.runScheduledSSLRenewal(ctx)
}

func (s *Server) urgentSSLExpiryNotice(ctx context.Context) (string, int, bool) {
	if s == nil || s.Config == nil {
		return "", 0, false
	}
	adminID, ok := admin.AdminIDFromContext(ctx)
	if !ok {
		return "", 0, false
	}
	preferences, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		return "", 0, false
	}
	adminPreferences, err := preferences.GetAdminNotificationPreferences(ctx, adminID)
	if err != nil || !mergeAdminNotificationPreferences(adminPreferences)["ssl_expiring"].WebUI {
		return "", 0, false
	}
	s.configMu.RLock()
	policy := s.Config.Server.Notifications
	s.configMu.RUnlock()
	if !policy.SSLExpiring {
		return "", 0, false
	}
	certificates, err := s.sslExpiryCertificates()
	if err != nil {
		return "", 0, false
	}
	var selectedDomain string
	selectedDays := policy.SSLExpiringDays + 1
	for _, item := range certificates {
		days := int(item.certificate.NotAfter.Sub(time.Now().UTC()).Hours() / 24)
		if days < 0 {
			days = 0
		}
		if days > policy.SSLExpiringDays || days >= selectedDays {
			continue
		}
		selectedDays = days
		selectedDomain = certificateFQDN(item.certificate)
	}
	if selectedDomain == "" {
		return "", 0, false
	}
	return selectedDomain, selectedDays, true
}

func sslReminderRung(days int) int {
	for _, rung := range []int{1, 3, 7, 14, 30} {
		if days <= rung {
			return rung
		}
	}
	return 0
}

func (s *Server) sslExpiryCertificates() ([]sslExpiryCertificate, error) {
	s.configMu.RLock()
	settings := s.Config.Server.SSL
	configDir := filepath.Dir(s.ConfigPath)
	s.configMu.RUnlock()
	pairs := make([][2]string, 0)
	if settings.Cert != "" {
		pairs = append(pairs, [2]string{settings.Cert, settings.Key})
	}
	addCertificateDirectory := func(directory string) {
		for _, name := range []string{"fullchain.pem", "cert.pem"} {
			pairs = append(pairs, [2]string{filepath.Join(directory, name), ""})
		}
	}
	for _, root := range []string{filepath.Join(configDir, "ssl", "letsencrypt"), filepath.Join(configDir, "ssl", "local"), "/etc/letsencrypt/live"} {
		entries, err := os.ReadDir(root)
		if err != nil {
			if os.IsNotExist(err) || os.IsPermission(err) {
				continue
			}
			return nil, fmt.Errorf("list certificate directory: %w", err)
		}
		for _, entry := range entries {
			if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
				continue
			}
			directory := filepath.Join(root, entry.Name())
			if entry.Name() == "staging" && root == filepath.Join(configDir, "ssl", "letsencrypt") {
				stagingEntries, readErr := os.ReadDir(directory)
				if readErr != nil {
					continue
				}
				for _, staged := range stagingEntries {
					if staged.IsDir() || staged.Type()&os.ModeSymlink != 0 {
						addCertificateDirectory(filepath.Join(directory, staged.Name()))
					}
				}
				continue
			}
			addCertificateDirectory(directory)
		}
	}
	unique := make(map[string]sslExpiryCertificate)
	for _, pair := range pairs {
		certificate, err := loadSSLCertificate(pair[0])
		if err != nil {
			continue
		}
		hash := sha256.Sum256(certificate.Raw)
		fingerprint := hex.EncodeToString(hash[:])
		unique[fingerprint] = sslExpiryCertificate{certificate: certificate, fingerprint: fingerprint}
	}
	result := make([]sslExpiryCertificate, 0, len(unique))
	for _, certificate := range unique {
		result = append(result, certificate)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].fingerprint < result[j].fingerprint })
	return result, nil
}

func loadSSLCertificate(path string) (*x509.Certificate, error) {
	if path == "" {
		return nil, errors.New("certificate path is empty")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(contents)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate PEM block is invalid")
	}
	return x509.ParseCertificate(block.Bytes)
}

func (s *Server) deliverSSLExpiryReminder(ctx context.Context, admins sslReminderAdmins, certificate *x509.Certificate, days, rung int, sentAt time.Time) error {
	if certificate == nil {
		return errors.New("SSL reminder certificate is unavailable")
	}
	adminIDs, err := admins.ListEnabledAdminIDs(ctx)
	if err != nil {
		return fmt.Errorf("list SSL reminder recipients: %w", err)
	}
	s.configMu.RLock()
	policy := s.Config.Server.Notifications
	adminPath := strings.Trim(s.Config.Server.AdminPath, "/")
	s.configMu.RUnlock()
	if adminPath == "" {
		adminPath = "administration"
	}
	link := "/server/" + adminPath + "/ssl"
	fqdn := certificateFQDN(certificate)
	if fqdn == "" {
		fqdn = "unknown"
	}
	urgent := rung == 7 || rung == 3 || rung == 1
	emailEnabled := urgent && policy.SSLExpiring && days <= policy.SSLExpiringDays && s.EmailService != nil && s.EmailService.Available()
	var templateValue adminEmailTemplate
	if emailEnabled {
		templateValue, err = s.loadAdminEmailTemplate("ssl_expiring")
		if err != nil {
			return fmt.Errorf("load SSL expiry email template: %w", err)
		}
	}
	for _, adminID := range adminIDs {
		message := fmt.Sprintf("TLS certificate for %s expires in %d days (%s).", fqdn, days, s.formatEmailTime(ctx, "", adminID, certificate.NotAfter))
		preferences, err := admins.GetAdminNotificationPreferences(ctx, adminID)
		if err != nil {
			return fmt.Errorf("load SSL reminder preferences for admin %d: %w", adminID, err)
		}
		preference := mergeAdminNotificationPreferences(preferences)["ssl_expiring"]
		if preference.WebUI {
			id, err := randomAdminNotificationID()
			if err != nil {
				return err
			}
			notification := &model.AdminNotification{ID: id, AdminID: adminID, Type: sslReminderNotificationType(rung), Title: "notifications.admin_event_ssl_expiring", Message: message, Link: link, CreatedAt: sentAt}
			if err := admins.CreateAdminNotification(ctx, notification); err != nil {
				return fmt.Errorf("store SSL reminder for admin %d: %w", adminID, err)
			}
			s.publishAdminNotification(notification)
		}
		if !emailEnabled || !preference.Email {
			continue
		}
		account, err := admins.GetAdminByID(ctx, adminID)
		if err != nil {
			return fmt.Errorf("load SSL reminder recipient %d: %w", adminID, err)
		}
		if account == nil {
			continue
		}
		recipient := account.NotificationEmail
		verified := account.NotificationEmail != "" && account.NotificationEmailVerified
		if !verified {
			recipient, verified = account.Email, account.EmailVerified
		}
		if !verified || recipient == "" {
			continue
		}
		if _, err := mail.ParseAddress(recipient); err != nil {
			continue
		}
		values := s.emailSampleData(recipient)
		values["fqdn"] = fqdn
		values["domain"] = fqdn
		values["expires_in"] = fmt.Sprint(days)
		values["days"] = fmt.Sprint(days)
		values["expiry_date"] = s.formatEmailTime(ctx, "", adminID, certificate.NotAfter)
		subject := renderAdminEmailText(templateValue.Subject, values)
		body := renderAdminEmailText(templateValue.Body, values)
		if err := s.EmailService.SendMessage(recipient, "", subject, body); err != nil {
			return fmt.Errorf("send SSL expiry reminder to admin %d: %w", adminID, err)
		}
	}
	return nil
}

func certificateFQDN(certificate *x509.Certificate) string {
	if certificate == nil {
		return ""
	}
	if len(certificate.DNSNames) > 0 {
		return certificate.DNSNames[0]
	}
	return certificate.Subject.CommonName
}

func sslReminderNotificationType(rung int) string {
	if rung <= 3 {
		return "error"
	}
	if rung <= 7 {
		return "warning"
	}
	return "info"
}

func randomAdminNotificationID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate SSL reminder notification ID: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}
