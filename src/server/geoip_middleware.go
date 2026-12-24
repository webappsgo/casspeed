package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
)

type geoIPRiskSignalContextKey struct{}

// GeoIPRiskSignal carries optional location and network signals for downstream risk controls.
type GeoIPRiskSignal struct {
	CountryCode  string
	City         string
	State1       string
	State2       string
	ASN          uint
	Organization string
}

// GeoIPRiskSignalFromContext returns GeoIP signals attached by middleware, when available.
func GeoIPRiskSignalFromContext(ctx context.Context) (GeoIPRiskSignal, bool) {
	signal, ok := ctx.Value(geoIPRiskSignalContextKey{}).(GeoIPRiskSignal)
	return signal, ok
}

func (s *Server) geoIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		s.configMu.RLock()
		geoConfig := config.GeoIPConfig{UnknownBehavior: "allow", TorBehavior: "allow"}
		if s.Config != nil {
			geoConfig = s.Config.Server.GeoIP
		}
		s.configMu.RUnlock()
		isTor := overlayRequestKind(r) == "tor"
		if !isTor {
			torHost := s.currentTorState().Hostname
			isTor = torHost != "" && sameOverlayHost(r.Host, torHost)
		}
		if isTor {
			if strings.EqualFold(strings.TrimSpace(geoConfig.TorBehavior), "block") {
				s.rejectNetworkRequest(w, r, "GeoIP Tor policy")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if isOverlayRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		ip := net.ParseIP(resolveClientIP(r, trustedProxyConfig(r)))
		if isGeoIPInternalIP(ip) || s.GeoIP == nil && s.geoIPCountryLookup == nil {
			next.ServeHTTP(w, r)
			return
		}
		var country string
		var available, found bool
		if s.geoIPCountryLookup != nil {
			country, available, found = s.geoIPCountryLookup(ip)
		} else {
			country, available, found = s.GeoIP.Country(ip)
		}
		if s.GeoIP != nil {
			if record, recordAvailable := s.GeoIP.Lookup(ip); recordAvailable {
				signalCountry := country
				if signalCountry == "" {
					signalCountry = record.CountryCode
				}
				signal := GeoIPRiskSignal{
					CountryCode: signalCountry, City: record.City, State1: record.State1,
					State2: record.State2, ASN: record.ASN, Organization: record.Organization,
				}
				r = r.WithContext(context.WithValue(r.Context(), geoIPRiskSignalContextKey{}, signal))
			}
		}
		if !available {
			s.logGeoIPUnavailableAt(time.Now().UTC())
			next.ServeHTTP(w, r)
			return
		}
		blocked := geoIPCountryBlocked(geoConfig, country, found)
		if blocked {
			s.rejectNetworkRequest(w, r, "GeoIP country policy")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) logGeoIPUnavailableAt(now time.Time) {
	s.geoIPUnavailableLogMu.Lock()
	if !s.geoIPUnavailableLoggedAt.IsZero() && now.Before(s.geoIPUnavailableLoggedAt.Add(time.Minute)) {
		s.geoIPUnavailableLogMu.Unlock()
		return
	}
	s.geoIPUnavailableLoggedAt = now
	s.geoIPUnavailableLogMu.Unlock()
	if s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("geoip_unavailable: country database is unavailable; country restrictions are failing open")
	}
}

func geoIPCountryBlocked(geoConfig config.GeoIPConfig, country string, found bool) bool {
	if !found {
		return strings.EqualFold(strings.TrimSpace(geoConfig.UnknownBehavior), "block")
	}
	allow := normalizeCountrySet(geoConfig.AllowCountries)
	deny := normalizeCountrySet(geoConfig.DenyCountries)
	country = strings.ToUpper(strings.TrimSpace(country))
	if len(allow) > 0 {
		_, allowed := allow[country]
		return !allowed
	}
	_, blocked := deny[country]
	return blocked
}

func isGeoIPInternalIP(address net.IP) bool {
	if address == nil {
		return false
	}
	parsed, err := netip.ParseAddr(address.String())
	if err != nil {
		return false
	}
	return parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsUnspecified() || parsed.IsMulticast()
}

func normalizeCountrySet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		code := strings.ToUpper(strings.TrimSpace(value))
		if len(code) == 2 {
			result[code] = struct{}{}
		}
	}
	return result
}
