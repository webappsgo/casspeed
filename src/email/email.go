package email

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type Config struct {
	Enabled  bool
	Host     string
	Port     int
	Username string
	Password string
	From     string
	FromName string
	TLS      string
	Domain   string
	Timeout  time.Duration
}

type Service struct {
	config *Config
	mu     sync.RWMutex
	ready  bool
}

// Available reports whether the configured SMTP transport passed its last probe.
func (s *Service) Available() bool {
	if s == nil || s.config == nil || !s.config.Enabled || s.config.Host == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready
}

// Endpoint returns the host and port configured for this service.
func (s *Service) Endpoint() (string, int) {
	if s == nil || s.config == nil {
		return "", 0
	}
	port := s.config.Port
	if port == 0 {
		port = 587
	}
	return s.config.Host, port
}

// TLSVerificationSkipped reports whether this service uses a private IP
// literal whose certificate cannot normally contain a matching SAN.
func (s *Service) TLSVerificationSkipped() bool {
	if s == nil || s.config == nil || s.config.TLS == "none" {
		return false
	}
	address, err := netip.ParseAddr(strings.TrimSpace(s.config.Host))
	if err != nil {
		return false
	}
	return isPrivateRelayAddress(address)
}

func isPrivateRelayAddress(address netip.Addr) bool {
	if address.Is4In6() {
		address = address.Unmap()
	}
	sharedCarrier := netip.MustParsePrefix("100.64.0.0/10")
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || sharedCarrier.Contains(address)
}

func NewService(cfg *Config) *Service {
	return &Service{config: cfg}
}

// Detect checks host and port candidates in order and returns the first SMTP
// service that completes its greeting and EHLO exchange.
func Detect(cfg *Config, hosts []string, ports []int) (*Service, string, int, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, "", 0, fmt.Errorf("email not configured")
	}
	var lastErr error
	for _, host := range hosts {
		if strings.TrimSpace(host) == "" {
			continue
		}
		for _, port := range ports {
			candidate := *cfg
			candidate.Host = host
			candidate.Port = port
			candidate.Timeout = 750 * time.Millisecond
			service := NewService(&candidate)
			if err := service.Probe(); err == nil {
				return service, host, port, nil
			} else {
				lastErr = err
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no SMTP detection candidates")
	}
	return nil, "", 0, lastErr
}

// Probe checks the SMTP greeting and EHLO exchange without sending a message.
func (s *Service) Probe() error {
	if s == nil || s.config == nil || !s.config.Enabled || s.config.Host == "" {
		return fmt.Errorf("email not configured")
	}
	client, err := s.newSMTPClient()
	if err == nil {
		err = client.Quit()
	}
	s.mu.Lock()
	s.ready = err == nil
	s.mu.Unlock()
	return err
}

func (s *Service) SendPasswordReset(to, token, appURL string) error {
	if !s.config.Enabled {
		return fmt.Errorf("email not configured")
	}

	subject := "Password Reset Request"
	body := fmt.Sprintf(`
Password Reset Request

Click the link below to reset your password:
%s/auth/password/reset?token=%s

This link expires in 1 hour.

If you did not request this, please ignore this email.
`, appURL, token)

	return s.send(to, subject, body)
}

func (s *Service) SendEmailVerification(to, token, appURL string) error {
	if !s.config.Enabled {
		return fmt.Errorf("email not configured")
	}

	subject := "Email Verification"
	body := fmt.Sprintf(`
Email Verification

Click the link below to verify your email:
%s/auth/verify?token=%s

If you did not create an account, please ignore this email.
`, appURL, token)

	return s.send(to, subject, body)
}

func (s *Service) send(to, subject, body string) error {
	return s.SendMessage(to, "", subject, body)
}

// SendMessage sends one message using the configured SMTP transport.
func (s *Service) SendMessage(to, replyTo, subject, body string) (returnErr error) {
	if s == nil || s.config == nil || !s.config.Enabled || s.config.Host == "" || !s.Available() {
		return fmt.Errorf("email not configured")
	}
	if strings.ContainsAny(subject, "\r\n") || strings.ContainsAny(replyTo, "\r\n") || strings.ContainsAny(s.config.FromName, "\r\n") {
		return fmt.Errorf("invalid email header")
	}
	toAddress, err := mail.ParseAddress(to)
	if err != nil || toAddress.Address != to {
		return fmt.Errorf("invalid recipient address")
	}
	from := s.config.From
	if from == "" {
		from = s.config.Username
	}
	fromAddress, err := mail.ParseAddress(from)
	if err != nil || fromAddress.Address != from {
		return fmt.Errorf("invalid sender address")
	}
	fromAddress.Name = s.config.FromName
	if replyTo != "" {
		parsed, parseErr := mail.ParseAddress(replyTo)
		if parseErr != nil || parsed.Address != replyTo {
			return fmt.Errorf("invalid reply address")
		}
	}
	if s.config.Username != "" && s.config.TLS == "none" {
		return fmt.Errorf("SMTP authentication requires TLS")
	}

	message, err := buildMessage(s.config, fromAddress, toAddress, replyTo, subject, body)
	if err != nil {
		return err
	}

	client, err := s.newSMTPClient()
	if err != nil {
		return err
	}
	quit := false
	defer func() {
		if !quit {
			returnErr = errors.Join(returnErr, client.Close())
		}
	}()
	if err := client.Mail(fromAddress.Address); err != nil {
		return err
	}
	if err := client.Rcpt(toAddress.Address); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(message); err != nil {
		_ = writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if err := client.Quit(); err != nil {
		return err
	}
	quit = true
	return nil
}

func buildMessage(config *Config, from, to *mail.Address, replyTo, subject, body string) ([]byte, error) {
	if strings.TrimSpace(body) == "" {
		return nil, fmt.Errorf("email body cannot be empty")
	}
	if !utf8.ValidString(subject) || !utf8.ValidString(body) {
		return nil, fmt.Errorf("email content must be valid UTF-8")
	}
	messageID, err := newMessageID(config.Domain)
	if err != nil {
		return nil, err
	}
	var message bytes.Buffer
	if err := writeFoldedHeader(&message, "From", from.String()); err != nil {
		return nil, err
	}
	if err := writeFoldedHeader(&message, "To", to.Address); err != nil {
		return nil, err
	}
	if replyTo != "" {
		reply, err := mail.ParseAddress(replyTo)
		if err != nil || reply.Address != replyTo {
			return nil, fmt.Errorf("invalid reply address")
		}
		if err := writeFoldedHeader(&message, "Reply-To", reply.String()); err != nil {
			return nil, err
		}
	}
	if err := writeFoldedHeader(&message, "Subject", subject); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(&message, "Date: %s\r\nMessage-ID: %s\r\nMIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\n", time.Now().Format(time.RFC1123Z), messageID); err != nil {
		return nil, err
	}
	multipartWriter := multipart.NewWriter(&message)
	if _, err := fmt.Fprintf(&message, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", multipartWriter.Boundary()); err != nil {
		return nil, err
	}
	plain := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
	if err := writeQuotedPrintablePart(multipartWriter, "text/plain; charset=UTF-8", plain); err != nil {
		return nil, err
	}
	htmlBody := "<!doctype html><html><body><p>" + strings.ReplaceAll(html.EscapeString(plain), "\n", "<br>\n") + "</p></body></html>"
	if err := writeQuotedPrintablePart(multipartWriter, "text/html; charset=UTF-8", htmlBody); err != nil {
		return nil, err
	}
	if err := multipartWriter.Close(); err != nil {
		return nil, err
	}
	return message.Bytes(), nil
}

func newMessageID(domain string) (string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" || strings.ContainsAny(domain, " <>\r\n\t") {
		domain = "localhost"
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate email Message-ID: %w", err)
	}
	return "<" + hex.EncodeToString(random[:]) + "@" + domain + ">", nil
}

func writeFoldedHeader(message *bytes.Buffer, name, value string) error {
	if strings.ContainsAny(name+value, "\r\n") {
		return fmt.Errorf("email header contains a line break")
	}
	words := headerWords(value)
	if len(words) == 0 {
		return fmt.Errorf("email header %s is empty", name)
	}
	line := name + ":"
	lineLength := len(line)
	for _, word := range words {
		separator := " "
		if lineLength+len(separator)+len(word) > 78 {
			line += "\r\n\t"
			lineLength = 1
			separator = ""
		}
		if lineLength+len(separator)+len(word) > 998 {
			return fmt.Errorf("email header %s exceeds 998 octets", name)
		}
		line += separator + word
		lineLength += len(separator) + len(word)
	}
	_, err := fmt.Fprintf(message, "%s\r\n", line)
	return err
}

func headerWords(value string) []string {
	if isASCII(value) {
		return strings.Fields(value)
	}
	words := make([]string, 0, (len(value)+44)/45)
	remaining := []byte(value)
	for len(remaining) > 0 {
		limit := len(remaining)
		if limit > 45 {
			limit = 45
			for limit > 0 && !utf8.RuneStart(remaining[limit]) {
				limit--
			}
		}
		words = append(words, "=?UTF-8?B?"+base64.StdEncoding.EncodeToString(remaining[:limit])+"?=")
		remaining = remaining[limit:]
	}
	return words
}

func isASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] > 0x7f {
			return false
		}
	}
	return true
}

func writeQuotedPrintablePart(writer *multipart.Writer, contentType, body string) error {
	header := make(map[string][]string)
	header["Content-Type"] = []string{contentType}
	header["Content-Transfer-Encoding"] = []string{"quoted-printable"}
	part, err := writer.CreatePart(header)
	if err != nil {
		return err
	}
	quoted := quotedprintable.NewWriter(part)
	if _, err := quoted.Write([]byte(body)); err != nil {
		_ = quoted.Close()
		return err
	}
	return quoted.Close()
}

func (s *Service) newSMTPClient() (*smtp.Client, error) {
	port := s.config.Port
	if port == 0 {
		port = 587
	}
	tlsMode := s.config.TLS
	if tlsMode == "" || (tlsMode != "auto" && tlsMode != "starttls" && tlsMode != "tls" && tlsMode != "none") {
		tlsMode = "auto"
	}
	implicitTLS := tlsMode == "tls" || (tlsMode == "auto" && port == 465)
	address := net.JoinHostPort(s.config.Host, strconv.Itoa(port))
	timeout := s.config.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	if implicitTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", address, s.tlsConfig())
	} else {
		conn, err = dialer.Dial("tcp", address)
	}
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout * 2))
	client, err := smtp.NewClient(conn, s.config.Host)
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	if !implicitTLS && tlsMode != "none" {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(s.tlsConfig()); err != nil {
				return nil, errors.Join(err, client.Close())
			}
		} else if tlsMode == "starttls" || s.config.Username != "" {
			return nil, errors.Join(fmt.Errorf("SMTP server does not offer STARTTLS"), client.Close())
		}
	}
	if s.config.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return nil, errors.Join(fmt.Errorf("SMTP server does not offer authentication"), client.Close())
		}
		if err := client.Auth(smtp.PlainAuth("", s.config.Username, s.config.Password, s.config.Host)); err != nil {
			return nil, errors.Join(err, client.Close())
		}
	}
	return client, nil
}

func (s *Service) tlsConfig() *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: s.config.Host}
	if s.TLSVerificationSkipped() {
		// The spec permits relaxed verification only for private IP literals.
		config.InsecureSkipVerify = true
	}
	return config
}
