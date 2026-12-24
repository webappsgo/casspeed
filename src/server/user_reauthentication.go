package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const reauthenticationRequired = "REAUTHENTICATION_REQUIRED"

type reauthenticationRequest struct {
	Password     string `json:"password"`
	SecondFactor *struct {
		Type  string          `json:"type"`
		Proof json.RawMessage `json:"proof"`
	} `json:"second_factor"`
}

func (s *Server) userAuthenticationFingerprint(r *http.Request, userID string) (string, bool) {
	var credential string
	if identity := pageIdentityFromRequest(r); identity != nil && identity.User != nil && model.UserIDString(identity.User.ID) == userID && identity.SessionID != "" {
		credential = "session:" + identity.SessionID
	} else if token, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && !token.Admin && token.UserID == userID && token.ID != "" {
		credential = "token:" + token.ID
	}
	if credential == "" {
		return "", false
	}
	digest := sha256.Sum256([]byte(credential))
	return hex.EncodeToString(digest[:]), true
}

func (s *Server) handleUserReauthentication(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	identity, err := s.dataRightsIdentity(r)
	if err != nil || identity == nil || identity.User == nil {
		s.writeReauthenticationRequired(w)
		return
	}
	userID := model.UserIDString(identity.User.ID)
	fingerprint, ok := s.userAuthenticationFingerprint(r, userID)
	if !ok {
		s.writeReauthenticationRequired(w)
		return
	}
	var request reauthenticationRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || !auth.VerifyPassword(request.Password, identity.User.PasswordHash) {
		s.writeReauthenticationRequired(w)
		return
	}
	mfaEnrolled := identity.User.TOTPEnabled || s.hasActivePasskey(r.Context(), "user", userID)
	if mfaEnrolled && request.SecondFactor == nil {
		s.writeReauthenticationRequired(w)
		return
	}
	if request.SecondFactor != nil {
		valid := false
		switch request.SecondFactor.Type {
		case "totp":
			if request.SecondFactor.Proof != nil {
				var code string
				valid = json.Unmarshal(request.SecondFactor.Proof, &code) == nil
				if valid {
					valid, _ = s.verifyUserTOTP(r.Context(), userID, code)
				}
			}
		case "recovery_key":
			if identity.User.TOTPEnabled && request.SecondFactor.Proof != nil {
				var code string
				valid = json.Unmarshal(request.SecondFactor.Proof, &code) == nil && strings.TrimSpace(code) != ""
				if valid {
					mfaStore, available := s.Store.(store.UserTOTPStore)
					if available {
						_, valid, _ = mfaStore.ConsumeUserRecoveryCode(r.Context(), userID, recoveryCodeHash(code))
					} else {
						valid = false
					}
				}
			}
		case "passkey":
			valid = s.verifyReauthenticationPasskey(w, r, identity.User, fingerprint, request.SecondFactor.Proof)
		default:
			s.writeReauthenticationRequired(w)
			return
		}
		if !valid {
			s.writeReauthenticationRequired(w)
			return
		}
	}
	proofStore, available := s.Store.(store.UserReauthenticationStore)
	if !available {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	expires := time.Now().UTC().Add(15 * time.Minute)
	if err := proofStore.SaveUserReauthenticationProof(r.Context(), &model.UserReauthenticationProof{UserID: userID, Fingerprint: fingerprint, ExpiresAt: expires}); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"verified": true, "expires_at": expires.Format(time.RFC3339)}})
}

func (s *Server) handleUserReauthenticationPasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	identity, err := s.dataRightsIdentity(r)
	if err != nil || identity == nil || identity.User == nil {
		s.writeReauthenticationRequired(w)
		return
	}
	userID := model.UserIDString(identity.User.ID)
	fingerprint, ok := s.userAuthenticationFingerprint(r, userID)
	if !ok {
		s.writeReauthenticationRequired(w)
		return
	}
	owner, err := s.loadPasskeyOwner(r.Context(), "user", userID)
	if err != nil || len(owner.creds) == 0 {
		s.writeReauthenticationRequired(w)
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
	if err := st.CreateWebAuthnChallenge(r.Context(), &model.WebAuthnChallenge{ID: digest, UserType: "user", UserID: userID, SessionJSON: string(serialized), Purpose: "reauthentication", Fingerprint: fingerprint, Origin: origin, RPID: parsedOrigin.Hostname(), ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": token, "publicKey": options.Response}})
}

func (s *Server) verifyReauthenticationPasskey(w http.ResponseWriter, r *http.Request, user *model.User, fingerprint string, raw json.RawMessage) bool {
	var proof struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) == 0 || decoder.Decode(&proof) != nil || decoder.Decode(&struct{}{}) != io.EOF || proof.ChallengeID == "" || len(proof.Credential) == 0 {
		return false
	}
	row, session, err := s.consumeWebAuthnChallenge(r, proof.ChallengeID)
	userID := model.UserIDString(user.ID)
	if err != nil || row.Purpose != "reauthentication" || row.UserType != "user" || row.UserID != userID || row.Fingerprint != fingerprint {
		return false
	}
	origin := strings.TrimSuffix(BuildURL(r, "/"), "/")
	parsedOrigin, err := url.Parse(origin)
	if err != nil || row.Origin != origin || parsedOrigin.Hostname() != row.RPID {
		return false
	}
	owner, err := s.loadPasskeyOwner(r.Context(), "user", userID)
	if err != nil {
		return false
	}
	wa, err := s.webAuthnForRequest(r)
	if err != nil {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(proof.Credential))
	credential, err := wa.FinishLogin(owner, *session, r)
	if err != nil {
		return false
	}
	st, ok := s.passkeyStore()
	if !ok {
		return false
	}
	stored, err := st.GetPasskey(r.Context(), base64.RawURLEncoding.EncodeToString(credential.ID))
	if err != nil || stored == nil || stored.UserType != "user" || stored.UserID != userID || !stored.Active {
		return false
	}
	credentialJSON, err := json.Marshal(credential)
	if err != nil {
		return false
	}
	now := time.Now().UTC()
	stored.CredentialJSON, stored.SignCount, stored.LastUsed = string(credentialJSON), credential.Authenticator.SignCount, &now
	return st.UpdatePasskey(r.Context(), stored) == nil
}

func (s *Server) consumeUserReauthentication(r *http.Request, userID string) bool {
	fingerprint, ok := s.userAuthenticationFingerprint(r, userID)
	if !ok {
		return false
	}
	proofStore, ok := s.Store.(store.UserReauthenticationStore)
	if !ok {
		return false
	}
	consumed, err := proofStore.ConsumeUserReauthenticationProof(r.Context(), userID, fingerprint, "", time.Now().UTC())
	return err == nil && consumed
}

func (s *Server) writeReauthenticationRequired(w http.ResponseWriter) {
	writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": reauthenticationRequired})
}
