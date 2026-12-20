package email

import (
	"bufio"
	"fmt"
	"net"
	"net/mail"
	"strings"
	"testing"
)

// ---- NewService tests ----------------------------------------------------

func TestNewService_StoresConfig(t *testing.T) {
	cfg := &Config{
		Enabled:  false,
		Host:     "smtp.example.com",
		Port:     587,
		Username: "user@example.com",
		From:     "noreply@example.com",
	}
	svc := NewService(cfg)
	if svc == nil {
		t.Fatal("NewService returned nil")
	}
	if svc.config != cfg {
		t.Error("config not stored correctly")
	}
}

// ---- SendPasswordReset when disabled ------------------------------------

func TestSendPasswordReset_WhenDisabled(t *testing.T) {
	cfg := &Config{Enabled: false}
	svc := NewService(cfg)

	err := svc.SendPasswordReset("user@example.com", "tok123", "https://example.com")
	if err == nil {
		t.Error("expected error when email is disabled")
	}
}

// ---- SendEmailVerification when disabled --------------------------------

func TestSendEmailVerification_WhenDisabled(t *testing.T) {
	cfg := &Config{Enabled: false}
	svc := NewService(cfg)

	err := svc.SendEmailVerification("user@example.com", "tok456", "https://example.com")
	if err == nil {
		t.Error("expected error when email is disabled")
	}
}

func TestSendPasswordReset_WhenSMTPUnavailable(t *testing.T) {
	svc := NewService(&Config{
		Enabled:  true,
		Host:     "127.0.0.1",
		Port:     0,
		Username: "mailer@example.com",
		From:     "noreply@example.com",
	})
	if err := svc.SendPasswordReset("user@example.com", "reset-token", "https://example.com"); err == nil {
		t.Fatal("SendPasswordReset should report an unavailable SMTP endpoint")
	}
}

func TestSendEmailVerification_WhenSMTPUnavailable(t *testing.T) {
	svc := NewService(&Config{
		Enabled:  true,
		Host:     "127.0.0.1",
		Port:     0,
		Username: "mailer@example.com",
	})
	if err := svc.SendEmailVerification("user@example.com", "verify-token", "https://example.com"); err == nil {
		t.Fatal("SendEmailVerification should report an unavailable SMTP endpoint")
	}
}

func TestAvailable(t *testing.T) {
	tests := []struct {
		name    string
		service *Service
		want    bool
	}{
		{name: "nil service"},
		{name: "nil config", service: NewService(nil)},
		{name: "disabled", service: NewService(&Config{Host: "smtp.example.com"})},
		{name: "missing host", service: NewService(&Config{Enabled: true})},
		{name: "configured but not probed", service: NewService(&Config{Enabled: true, Host: "smtp.example.com"})},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.service.Available(); got != test.want {
				t.Fatalf("Available() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestProbeMarksSMTPAvailableAfterEHLO(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close SMTP test listener: %v", err)
		}
	}()
	serverErr := make(chan error, 1)
	go serveTestSMTP(t, listener, make(chan string, 1), serverErr)
	port := listener.Addr().(*net.TCPAddr).Port
	service := NewService(&Config{Enabled: true, Host: "127.0.0.1", Port: port, From: "sender@example.com", TLS: "none"})
	if service.Available() {
		t.Fatal("SMTP became available before its handshake")
	}
	if err := service.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if !service.Available() {
		t.Fatal("SMTP remained unavailable after a successful EHLO handshake")
	}
	select {
	case err := <-serverErr:
		t.Fatalf("SMTP test server: %v", err)
	default:
	}
}

func TestDetectUsesFirstHostPortThatCompletesEHLO(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close SMTP test listener: %v", err)
		}
	}()
	serverErr := make(chan error, 1)
	go serveTestSMTP(t, listener, make(chan string, 1), serverErr)
	port := listener.Addr().(*net.TCPAddr).Port
	service, host, detectedPort, err := Detect(&Config{Enabled: true, From: "sender@example.test", TLS: "none"}, []string{"127.0.0.2", "127.0.0.1"}, []int{port})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if host != "127.0.0.1" || detectedPort != port || !service.Available() {
		t.Fatalf("Detect() = (%q, %d, available %t), want local successful endpoint", host, detectedPort, service.Available())
	}
	if gotHost, gotPort := service.Endpoint(); gotHost != host || gotPort != port {
		t.Fatalf("detected service endpoint = %q:%d, want %q:%d", gotHost, gotPort, host, port)
	}
}

func TestProbeLeavesSMTPUnavailableWhenConnectionFails(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{Enabled: true, Host: "127.0.0.1", Port: port, From: "sender@example.com", TLS: "none"})
	if err := service.Probe(); err == nil {
		t.Fatal("Probe() succeeded for a closed SMTP port")
	}
	if service.Available() {
		t.Fatal("SMTP remained available after a failed handshake")
	}
}

func TestTLSVerificationExceptionOnlyAppliesToPrivateIPLiteral(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{host: "10.0.0.1", want: true},
		{host: "172.31.255.254", want: true},
		{host: "192.168.1.1", want: true},
		{host: "100.64.0.1", want: true},
		{host: "127.0.0.1", want: true},
		{host: "169.254.1.1", want: true},
		{host: "::1", want: true},
		{host: "fd00::1", want: true},
		{host: "fe80::1", want: true},
		{host: "8.8.8.8", want: false},
		{host: "mail.example.test", want: false},
	}
	for _, test := range tests {
		t.Run(test.host, func(t *testing.T) {
			service := NewService(&Config{Enabled: true, Host: test.host, TLS: "auto"})
			if got := service.TLSVerificationSkipped(); got != test.want {
				t.Fatalf("TLSVerificationSkipped() = %t, want %t", got, test.want)
			}
			if got := service.tlsConfig().InsecureSkipVerify; got != test.want {
				t.Fatalf("InsecureSkipVerify = %t, want %t", got, test.want)
			}
		})
	}
	if NewService(&Config{Enabled: true, Host: "127.0.0.1", TLS: "none"}).TLSVerificationSkipped() {
		t.Fatal("plaintext SMTP must not report a TLS verification exception")
	}
}

func TestBuildMessageUsesRFC5322HeadersAndMultipartAlternative(t *testing.T) {
	from, err := mail.ParseAddress("Équipe <sender@example.test>")
	if err != nil {
		t.Fatal(err)
	}
	to, err := mail.ParseAddress("user@example.test")
	if err != nil {
		t.Fatal(err)
	}
	subject := strings.Repeat("État du service ", 80)
	body := "Service recovered.\nStatus: healthy.\n<script>alert(1)</script>"
	message, err := buildMessage(&Config{Domain: "example.test"}, from, to, "", subject, body)
	if err != nil {
		t.Fatalf("buildMessage() error = %v", err)
	}
	text := string(message)
	for _, expected := range []string{"Date:", "Message-ID: <", "MIME-Version: 1.0", "Auto-Submitted: auto-generated", "Content-Type: multipart/alternative; boundary=", "Content-Type: text/plain; charset=UTF-8", "Content-Type: text/html; charset=UTF-8", "Content-Transfer-Encoding: quoted-printable", "=?UTF-8?B?", "&lt;script&gt;"} {
		if !strings.Contains(text, expected) {
			t.Errorf("message is missing %q", expected)
		}
	}
	for _, line := range strings.Split(text, "\r\n") {
		if len(line) > 998 {
			t.Errorf("message line has %d octets, maximum is 998", len(line))
		}
	}
}

func TestSendMessageRejectsInvalidConfigurationAndHeaders(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		to      string
		replyTo string
		subject string
	}{
		{name: "nil config", to: "user@example.com", subject: "hello"},
		{name: "disabled", config: &Config{Host: "smtp.example.com"}, to: "user@example.com", subject: "hello"},
		{name: "missing host", config: &Config{Enabled: true}, to: "user@example.com", subject: "hello"},
		{name: "subject newline", config: validConfig(), to: "user@example.com", subject: "hello\r\nBcc: victim@example.com"},
		{name: "reply newline", config: validConfig(), to: "user@example.com", replyTo: "sender@example.com\nBcc: victim@example.com", subject: "hello"},
		{name: "from name newline", config: &Config{Enabled: true, Host: "smtp.example.com", From: "sender@example.com", FromName: "Sender\r\nBcc: victim@example.com"}, to: "user@example.com", subject: "hello"},
		{name: "invalid recipient", config: validConfig(), to: "not an address", subject: "hello"},
		{name: "display recipient", config: validConfig(), to: "User <user@example.com>", subject: "hello"},
		{name: "invalid sender", config: &Config{Enabled: true, Host: "smtp.example.com", From: "not an address"}, to: "user@example.com", subject: "hello"},
		{name: "display sender", config: &Config{Enabled: true, Host: "smtp.example.com", From: "Sender <sender@example.com>"}, to: "user@example.com", subject: "hello"},
		{name: "invalid reply", config: validConfig(), to: "user@example.com", replyTo: "not an address", subject: "hello"},
		{name: "display reply", config: validConfig(), to: "user@example.com", replyTo: "Sender <sender@example.com>", subject: "hello"},
		{name: "authentication without TLS", config: &Config{Enabled: true, Host: "smtp.example.com", Username: "sender@example.com", From: "sender@example.com", TLS: "none"}, to: "user@example.com", subject: "hello"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := NewService(test.config)
			if err := service.SendMessage(test.to, test.replyTo, test.subject, "body"); err == nil {
				t.Fatal("SendMessage() expected an error")
			}
		})
	}
}

func validConfig() *Config {
	return &Config{Enabled: true, Host: "smtp.example.com", From: "sender@example.com"}
}

func TestSendMessageDeliversPlainSMTPMessage(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close SMTP test listener: %v", err)
		}
	}()
	message := make(chan string, 1)
	serverErr := make(chan error, 1)
	go serveTestSMTP(t, listener, message, serverErr)

	address := listener.Addr().(*net.TCPAddr)
	service := NewService(&Config{
		Enabled: true, Host: "127.0.0.1", Port: address.Port,
		From: "sender@example.com", FromName: "Example Sender", TLS: "none",
	})
	service.mu.Lock()
	service.ready = true
	service.mu.Unlock()
	if err := service.SendMessage("user@example.com", "reply@example.com", "Hello", "message body"); err != nil {
		t.Fatalf("SendMessage() error = %v", err)
	}
	select {
	case got := <-message:
		for _, want := range []string{
			`From: "Example Sender" <sender@example.com>`, "To: user@example.com",
			"Reply-To: <reply@example.com>", "Subject: Hello", "message body",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("delivered message missing %q: %s", want, got)
			}
		}
	case err := <-serverErr:
		t.Fatalf("SMTP test server: %v", err)
	}
}

func serveTestSMTP(t *testing.T, listener net.Listener, delivered chan<- string, failures chan<- error) {
	t.Helper()
	conn, err := listener.Accept()
	if err != nil {
		failures <- err
		return
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close SMTP test connection: %v", err)
		}
	}()
	reader := bufio.NewReader(conn)
	if _, err := fmt.Fprintln(conn, "220 localhost ESMTP"); err != nil {
		failures <- err
		return
	}
	var body strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			failures <- err
			return
		}
		command := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(command, "EHLO "):
			_, err = fmt.Fprint(conn, "250-localhost\r\n250 OK\r\n")
		case strings.HasPrefix(command, "MAIL FROM:"), strings.HasPrefix(command, "RCPT TO:"):
			_, err = fmt.Fprintln(conn, "250 OK")
		case command == "DATA":
			_, err = fmt.Fprintln(conn, "354 End data with <CR><LF>.<CR><LF>")
			if err == nil {
				for {
					line, err = reader.ReadString('\n')
					if err != nil {
						failures <- err
						return
					}
					if strings.TrimSpace(line) == "." {
						break
					}
					body.WriteString(line)
				}
				delivered <- body.String()
				_, err = fmt.Fprintln(conn, "250 queued")
			}
		case command == "QUIT":
			_, err = fmt.Fprintln(conn, "221 bye")
			if err != nil {
				failures <- err
			}
			return
		default:
			_, err = fmt.Fprintln(conn, "500 unsupported command")
		}
		if err != nil {
			failures <- err
			return
		}
	}
}
