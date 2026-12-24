package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

func (s *Server) handleAdminProfilePasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	account, ok := s.passkeyAdminIdentity(r)
	if !ok || !s.passkeyAdminMutationAllowed(r, account.ID) {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	owner, err := s.loadPasskeyOwner(r.Context(), "admin", strconv.Itoa(account.ID))
	if err != nil || owner == nil || len(owner.creds) == 0 {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": reauthenticationRequired})
		return
	}
	fingerprint, ok := adminAuthenticationFingerprint(r, account.ID)
	if !ok {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": reauthenticationRequired})
		return
	}
	wa, err := s.webAuthnForRequest(r)
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	options, session, err := wa.BeginLogin(owner, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	st, available := s.passkeyStore()
	if !available {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	digest, token, err := passkeyChallengeKey()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	serialized, err := json.Marshal(session)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	origin := strings.TrimSuffix(BuildURL(r, "/"), "/")
	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Host == "" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	challenge := &model.WebAuthnChallenge{ID: digest, UserType: "admin", UserID: strconv.Itoa(account.ID), SessionJSON: string(serialized), Purpose: "reauthentication", Fingerprint: fingerprint, Origin: origin, RPID: parsedOrigin.Hostname(), ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}
	if err := st.CreateWebAuthnChallenge(r.Context(), challenge); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": token, "publicKey": options.Response}})
}

func adminAuthenticationFingerprint(r *http.Request, adminID int) (string, bool) {
	credential := ""
	if cookie, err := r.Cookie("admin_session"); err == nil && cookie.Value != "" {
		credential = "session:" + cookie.Value
	} else if token, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && token.Admin && token.ID == strconv.Itoa(adminID) && token.ID != "" {
		credential = "token:" + token.ID
	}
	if credential == "" {
		return "", false
	}
	digest := sha256.Sum256([]byte(credential))
	return hex.EncodeToString(digest[:]), true
}
