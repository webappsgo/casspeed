package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

func blocklistHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		lookupContext, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		addresses, err := net.DefaultResolver.LookupNetIP(lookupContext, "ip", host)
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("blocklist URL host could not be verified")
		}
		for _, target := range addresses {
			if unsafeBlocklistAddress(target) {
				return nil, errors.New("blocklist URL resolves to a prohibited address")
			}
		}
		var dialErr error
		for _, target := range addresses {
			connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(target.String(), port))
			if err == nil {
				return connection, nil
			}
			dialErr = err
		}
		return nil, dialErr
	}}
	return &http.Client{Timeout: 30 * time.Second, Transport: transport, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !strings.EqualFold(request.URL.Scheme, "https") {
			return errors.New("blocklist redirect must remain HTTPS")
		}
		return validateBlocklistURLTarget(request.Context(), request.URL.String())
	}}
}
