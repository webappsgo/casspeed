package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-jose/go-jose/v4"
)

const oidcBackchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

var oidcBackchannelReplay = struct {
	sync.Mutex
	entries map[string]time.Time
}{entries: make(map[string]time.Time)}

type oidcLogoutClaims struct {
	Issuer   string         `json:"iss"`
	Audience any            `json:"aud"`
	IssuedAt int64          `json:"iat"`
	Expires  int64          `json:"exp"`
	JTI      string         `json:"jti"`
	SID      string         `json:"sid"`
	Subject  string         `json:"sub"`
	Nonce    any            `json:"nonce"`
	Events   map[string]any `json:"events"`
}

func (s *Server) handleOIDCBackchannelLogout(w http.ResponseWriter, r *http.Request, providerName string) {
	noStore := func() { w.Header().Set("Cache-Control", "no-store") }
	fail := func(status int, code, description string) {
		noStore()
		writeUserJSON(w, status, map[string]string{"error": code, "error_description": description})
	}
	provider, ok := s.oidcProvider(providerName)
	if !ok || !provider.BackchannelLogout {
		fail(http.StatusNotFound, "invalid_request", "provider not found")
		return
	}
	if r.Method != http.MethodPost || !strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]), "application/x-www-form-urlencoded") {
		fail(http.StatusUnsupportedMediaType, "invalid_request", "unsupported request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(http.StatusRequestEntityTooLarge, "invalid_request", "logout request is too large")
		} else {
			fail(http.StatusBadRequest, "invalid_request", "invalid logout request")
		}
		return
	}
	logoutToken := r.PostForm.Get("logout_token")
	if logoutToken == "" || len(logoutToken) > 4<<10 || len(r.PostForm["logout_token"]) != 1 {
		fail(http.StatusBadRequest, "invalid_request", "invalid logout request")
		return
	}
	claims, err := verifyOIDCBackchannelToken(r.Context(), provider, logoutToken)
	if err != nil {
		if s.Logger != nil && s.Logger.Security != nil {
			s.Logger.Security.Printf("OIDC back-channel logout rejected provider=%s reason=%s", providerName, err)
		}
		fail(http.StatusBadRequest, "invalid_request", "invalid logout token")
		return
	}
	replayKey := providerName + ":" + claims.JTI
	if s.Cache != nil {
		if _, err := s.Cache.Get(r.Context(), "oidc:bcl:"+providerName+":"+claims.JTI); err == nil {
			fail(http.StatusBadRequest, "invalid_request", "invalid logout token")
			return
		}
	} else if oidcBackchannelReplaySeen(replayKey, time.Now()) {
		fail(http.StatusBadRequest, "invalid_request", "invalid logout token")
		return
	}
	logoutStore, ok := s.Store.(store.OIDCBackchannelLogoutStore)
	if !ok {
		fail(http.StatusServiceUnavailable, "temporarily_unavailable", "logout is temporarily unavailable")
		return
	}
	match := claims.SID
	bySID := match != ""
	if !bySID {
		match = claims.Subject
	}
	userIDs, adminIDs, err := logoutStore.ListOIDCBackchannelSessions(r.Context(), providerName, match, bySID)
	if err != nil {
		fail(http.StatusServiceUnavailable, "temporarily_unavailable", "logout is temporarily unavailable")
		return
	}
	subHash := sha256.Sum256([]byte(claims.Subject))
	jtiHash := sha256.Sum256([]byte(claims.JTI))
	maskedSub := hex.EncodeToString(subHash[:])[:16]
	if s.Logger == nil || s.Logger.Audit == nil {
		fail(http.StatusServiceUnavailable, "temporarily_unavailable", "logout is temporarily unavailable")
		return
	}
	if s.Logger != nil {
		if err := s.Logger.AuditLogError("oidc.backchannel_logout", map[string]any{"provider": providerName, "revoked": len(userIDs) + len(adminIDs), "sub": maskedSub, "token_id": hex.EncodeToString(jtiHash[:])[:16]}); err != nil {
			fail(http.StatusServiceUnavailable, "temporarily_unavailable", "logout is temporarily unavailable")
			return
		}
	}
	if err := logoutStore.DeleteOIDCBackchannelSessions(r.Context(), userIDs, adminIDs); err != nil {
		fail(http.StatusServiceUnavailable, "temporarily_unavailable", "logout is temporarily unavailable")
		return
	}
	if s.Cache != nil {
		if err := s.Cache.Set(r.Context(), "oidc:bcl:"+providerName+":"+claims.JTI, "1", 10*time.Minute); err != nil && s.Logger != nil && s.Logger.Security != nil {
			s.Logger.Security.Printf("OIDC back-channel replay state unavailable provider=%s", providerName)
		}
	} else {
		oidcBackchannelRemember(replayKey, time.Now().Add(10*time.Minute))
	}
	noStore()
	w.WriteHeader(http.StatusOK)
}

func verifyOIDCBackchannelToken(ctx context.Context, provider config.OIDCProviderConfig, raw string) (oidcLogoutClaims, error) {
	metadata, err := loadExternalOIDCMetadata(ctx, provider)
	if err != nil {
		return oidcLogoutClaims{}, err
	}
	parsed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512})
	if err != nil || len(parsed.Signatures) != 1 {
		return oidcLogoutClaims{}, errors.New("invalid signed token")
	}
	header := parsed.Signatures[0].Protected
	if header.Algorithm == string(jose.EdDSA) || !containsOIDCString(metadata.algorithms, header.Algorithm) {
		return oidcLogoutClaims{}, errors.New("signing algorithm is not allowed")
	}
	kid := strings.TrimSpace(header.KeyID)
	if kid == "" {
		return oidcLogoutClaims{}, errors.New("missing signing key id")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, metadata.jwksURL, nil)
	if err != nil {
		return oidcLogoutClaims{}, err
	}
	response, err := metadata.client.Do(request)
	if err != nil {
		return oidcLogoutClaims{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return oidcLogoutClaims{}, errors.New("JWKS request failed")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil || len(body) > 1<<20 {
		return oidcLogoutClaims{}, errors.New("invalid JWKS response")
	}
	var set jose.JSONWebKeySet
	if json.Unmarshal(body, &set) != nil {
		return oidcLogoutClaims{}, errors.New("invalid JWKS")
	}
	keys := set.Key(kid)
	if len(keys) != 1 {
		return oidcLogoutClaims{}, errors.New("unknown signing key")
	}
	verified, err := parsed.Verify(keys[0].Key)
	if err != nil {
		return oidcLogoutClaims{}, errors.New("signature verification failed")
	}
	var claims oidcLogoutClaims
	if json.Unmarshal(verified, &claims) != nil {
		return oidcLogoutClaims{}, errors.New("invalid claims")
	}
	if fmt.Sprint(header.ExtraHeaders[jose.HeaderType]) != "logout+jwt" {
		return oidcLogoutClaims{}, errors.New("invalid token type")
	}
	if claims.Issuer != provider.Issuer || !oidcLogoutAudienceContains(claims.Audience, provider.ClientID) || claims.IssuedAt <= 0 || claims.JTI == "" || claims.Nonce != nil || (claims.SID == "" && claims.Subject == "") || claims.Events == nil || claims.Events[oidcBackchannelEvent] == nil {
		return oidcLogoutClaims{}, errors.New("required claims are invalid")
	}
	skew := 2 * time.Minute
	if provider.ClockSkew != "" {
		if parsedSkew, parseErr := time.ParseDuration(provider.ClockSkew); parseErr == nil {
			skew = parsedSkew
		}
	}
	now := time.Now()
	issued := time.Unix(claims.IssuedAt, 0)
	if issued.After(now) || now.Sub(issued) > skew || claims.Expires != 0 && time.Unix(claims.Expires, 0).Before(now) {
		return oidcLogoutClaims{}, errors.New("token time claims are invalid")
	}
	return claims, nil
}

func oidcLogoutAudienceContains(value any, clientID string) bool {
	switch audience := value.(type) {
	case string:
		return audience == clientID
	case []any:
		for _, entry := range audience {
			if text, ok := entry.(string); ok && text == clientID {
				return true
			}
		}
	}
	return false
}

func oidcBackchannelReplaySeen(key string, now time.Time) bool {
	oidcBackchannelReplay.Lock()
	defer oidcBackchannelReplay.Unlock()
	for entry, expires := range oidcBackchannelReplay.entries {
		if !now.Before(expires) {
			delete(oidcBackchannelReplay.entries, entry)
		}
	}
	expires, exists := oidcBackchannelReplay.entries[key]
	return exists && now.Before(expires)
}

func oidcBackchannelRemember(key string, expires time.Time) {
	oidcBackchannelReplay.Lock()
	defer oidcBackchannelReplay.Unlock()
	oidcBackchannelReplay.entries[key] = expires
}
