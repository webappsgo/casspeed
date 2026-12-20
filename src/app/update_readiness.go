package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/update"
)

func serveWithUpdateReadiness(parent context.Context, serve func(context.Context, chan<- struct{}) error, externalReady chan<- struct{}, dataDir, version string, deadline time.Time, httpListener, httpsListener net.Listener) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ready := make(chan struct{})
	serveResult := make(chan error, 1)
	go func() { serveResult <- serve(ctx, ready) }()
	select {
	case <-ready:
		if externalReady != nil {
			close(externalReady)
		}
	case err := <-serveResult:
		return fmt.Errorf("updated server stopped before listener readiness: %v", err)
	case <-time.After(time.Until(deadline)):
		cancel()
		return errors.Join(errors.New("updated server did not bind its listeners within 60 seconds"), waitForServeResult(serveResult))
	}

	client, target, err := updateReadinessClient(httpListener, httpsListener)
	if err != nil {
		cancel()
		return errors.Join(err, waitForServeResult(serveResult))
	}
	defer client.CloseIdleConnections()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		requestCtx, requestCancel := context.WithTimeout(ctx, 2*time.Second)
		request, requestErr := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
		if requestErr == nil {
			response, requestErr := client.Do(request)
			if requestErr == nil && response != nil {
				_ = response.Body.Close()
				if response.StatusCode == http.StatusOK {
					requestCancel()
					if err := update.MarkReady(dataDir, version); err != nil {
						cancel()
						return errors.Join(fmt.Errorf("write update readiness marker: %w", err), waitForServeResult(serveResult))
					}
					return <-serveResult
				}
			}
		}
		requestCancel()
		select {
		case err := <-serveResult:
			return fmt.Errorf("updated server stopped before passing local readiness: %v", err)
		case <-time.After(time.Until(deadline)):
			cancel()
			return errors.Join(errors.New("updated server did not pass local readiness within 60 seconds"), waitForServeResult(serveResult))
		case <-ticker.C:
		}
	}
}

func waitForServeResult(result <-chan error) error {
	if err := <-result; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("stop updated server: %w", err)
	}
	return nil
}

func updateReadinessClient(httpListener, httpsListener net.Listener) (*http.Client, string, error) {
	listener := httpListener
	if listener != nil {
		return &http.Client{Timeout: 3 * time.Second}, readinessURL("http", listener.Addr()), nil
	}
	listener = httpsListener
	if listener == nil {
		return nil, "", errors.New("updated server has no listener for local readiness")
	}
	// The request is pinned to the local listener; its purpose is availability,
	// so the listener's locally configured certificate is not an identity check.
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &http.Client{Timeout: 3 * time.Second, Transport: transport}, readinessURL("https", listener.Addr()), nil
}

func readinessURL(scheme string, address net.Addr) string {
	host, port, err := net.SplitHostPort(address.String())
	ipv6Wildcard := host == "::" || strings.Contains(address.String(), "[::]")
	if err != nil || host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
		if ipv6Wildcard {
			host = "::1"
		}
	}
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: "/healthz"}).String()
}
