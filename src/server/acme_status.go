package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func (s *Server) sslCertificateStatus(ctx context.Context, settings config.SSLConfig) map[string]any {
	source, expiresAt := s.activeCertificateMetadata(settings)
	var lastAttempt any
	var lastError any
	if s.SchedulerStore != nil {
		attemptedAt, errorCode, err := s.SchedulerStore.GetACMECertificateAttempt(ctx)
		if err == nil {
			if attemptedAt != nil {
				lastAttempt = attemptedAt.UTC().Format(time.RFC3339)
			}
			if errorCode != "" {
				lastError = errorCode
			}
		}
	}
	return map[string]any{
		"certificate_source": source,
		"expires_at":         expiresAt,
		"last_attempt_at":    lastAttempt,
		"last_error_code":    lastError,
	}
}

func (s *Server) activeCertificateMetadata(settings config.SSLConfig) (string, any) {
	configDir := filepath.Dir(s.ConfigPath)
	fqdn := startupFQDN()
	domainSetting := strings.Join(requestDomains(), ",")
	if domainSetting == "" {
		domainSetting, _ = os.Hostname()
	}
	if domainSetting == "" {
		domainSetting = strings.TrimSpace(os.Getenv("HOSTNAME"))
	}
	domains := resolveACMEDomains(settings.LetsEncrypt.Domains, fqdn, domainSetting)
	candidates := make([][2]string, 0, 5)
	if settings.Cert != "" && settings.Key != "" {
		candidates = append(candidates, [2]string{settings.Cert, settings.Key})
	}
	if len(domains) != 0 {
		certificateName := strings.TrimPrefix(domains[0], "*.")
		managedDirectory := filepath.Join(configDir, "ssl", "letsencrypt", certificateName)
		if settings.LetsEncrypt.Staging {
			managedDirectory = filepath.Join(configDir, "ssl", "letsencrypt", "staging", certificateName)
		}
		directories := []string{managedDirectory}
		for _, directory := range []string{
			filepath.Join(configDir, "ssl", "letsencrypt", certificateName),
			filepath.Join(configDir, "ssl", "letsencrypt", "staging", certificateName),
			filepath.Join(configDir, "ssl", "local", certificateName),
			filepath.Join("/etc/letsencrypt/live", certificateName),
		} {
			if directory != managedDirectory {
				directories = append(directories, directory)
			}
		}
		for _, directory := range directories {
			candidates = append(candidates, [2]string{filepath.Join(directory, "fullchain.pem"), filepath.Join(directory, "privkey.pem")})
			candidates = append(candidates, [2]string{filepath.Join(directory, "cert.pem"), filepath.Join(directory, "privkey.pem")})
		}
	}
	for _, pair := range candidates {
		certificate, err := tlsLoadCertificate(pair[0], pair[1])
		if err != nil || certificate == nil {
			continue
		}
		source := certificateSourceForPath(pair[0], configDir)
		return source, certificate.NotAfter.UTC().Format(time.RFC3339)
	}
	return "none", nil
}

func certificateSourceForPath(certificatePath, configDir string) string {
	if isWithinDirectory(certificatePath, filepath.Join(configDir, "ssl", "letsencrypt")) {
		return "app"
	}
	if isWithinDirectory(certificatePath, "/etc/letsencrypt") {
		return "system"
	}
	return "user"
}

func tlsLoadCertificate(certificatePath, keyPath string) (*x509.Certificate, error) {
	certificatePEM, err := os.ReadFile(certificatePath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, err
	}
	return x509.ParseCertificate(pair.Certificate[0])
}

func isWithinDirectory(path, directory string) bool {
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	absoluteDirectory, err := filepath.Abs(directory)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(absoluteDirectory, absolutePath)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
