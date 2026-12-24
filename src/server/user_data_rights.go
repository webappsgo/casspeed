package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

const userDataExportTTL = 7 * 24 * time.Hour
const userDataRequestRetention = 30 * 24 * time.Hour
const userDataExportThreshold = 10
const userDataExportWindow = time.Hour

func writeLocalizedPageHTTPError(w http.ResponseWriter, r *http.Request, status int) {
	key := "errors.http_500_message"
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge, http.StatusMethodNotAllowed:
		key = "errors.http_400_message"
	case http.StatusUnauthorized:
		key = "errors.http_401_message"
	case http.StatusForbidden:
		key = "errors.http_403_message"
	case http.StatusNotFound:
		key = "errors.http_404_message"
	case http.StatusServiceUnavailable, http.StatusTooManyRequests:
		key = "errors.http_503_message"
	}
	http.Error(w, serverAdminCatalog(r).T(key, nil), status)
}

var errUserDataExportRateLimit = errors.New("user data export rate limit exceeded")

type userDataExportRateKey struct {
	server *Server
	userID string
}

type userDataExportCache struct {
	sync.Mutex
	requests map[userDataExportRateKey][]time.Time
	alerts   map[userDataExportRateKey]time.Time
}

var userExports = userDataExportCache{requests: make(map[userDataExportRateKey][]time.Time), alerts: make(map[userDataExportRateKey]time.Time)}

type userDataExportDocument struct {
	Format         int                          `json:"format"`
	ExportedAt     time.Time                    `json:"exported_at"`
	Profile        map[string]any               `json:"profile"`
	ProfileAssets  []userDataExportAsset        `json:"profile_assets"`
	Settings       *model.UserSettings          `json:"settings"`
	Devices        []*model.Device              `json:"devices"`
	SpeedTests     []*model.SpeedTest           `json:"speed_tests"`
	LoginActivity  []store.UserLoginActivity    `json:"login_activity"`
	APIDailyUsage  []store.UserDailyAPIActivity `json:"api_daily_usage"`
	APITokens      []map[string]any             `json:"api_tokens"`
	Notifications  []*model.Notification        `json:"notifications"`
	ConsentHistory []store.UserConsentRecord    `json:"consent_history"`
	OwnedResources map[string][]map[string]any  `json:"owned_resources"`
}

type userDataExportAsset struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	DataBase64  string `json:"data_base64"`
}

var userDataExportPage = template.Must(template.New("user-data-export").Parse(`<p>{{.Lead}}</p>{{if .Success}}<p role="status">{{.Success}}</p>{{end}}{{if .Download}}<p role="status"><a href="{{.Download}}">{{.DownloadLabel}}</a></p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<h2>{{.ExportTitle}}</h2><form class="stack" method="post" action="/users/data/export"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="export-password">{{.PasswordLabel}}</label><input class="input" id="export-password" name="current_password" type="password" autocomplete="current-password" required>{{if .RequireTOTP}}<label for="export-code">{{.CodeLabel}}</label><input class="input" id="export-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>{{end}}<button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.ExportButton}}</button></form><h2>{{.DeleteTitle}}</h2><p>{{.DeleteWarning}}</p><form class="stack" method="post" action="/users/data/delete"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="delete-username">{{.UsernameLabel}}</label><input class="input" id="delete-username" name="confirm_username" autocomplete="username" required><label for="delete-password">{{.PasswordLabel}}</label><input class="input" id="delete-password" name="current_password" type="password" autocomplete="current-password" required>{{if .RequireTOTP}}<label for="delete-code">{{.CodeLabel}}</label><input class="input" id="delete-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>{{end}}<button class="btn btn-danger" type="button" popovertarget="delete-account-confirm">{{.DeleteButton}}</button><div id="delete-account-confirm" popover aria-labelledby="delete-account-confirm-title"><h3 id="delete-account-confirm-title">{{.DeleteTitle}}</h3><p>{{.DeleteWarning}}</p><button class="btn btn-secondary" type="button" popovertarget="delete-account-confirm" popovertargetaction="hide">{{.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{.Loading}}">{{.DeleteButton}}</button></div></form>`))

var userDataRequestPage = template.Must(template.New("user-data-request").Parse(`<p>{{.KindLabel}}: {{.Kind}}</p><p>{{.RequestIDLabel}}: <code class="long-string">{{.RequestID}}</code></p><p role="status">{{.StatusLabel}}: <strong>{{.Status}}</strong></p>{{if .Failure}}<p role="alert">{{.Failure}}</p>{{end}}{{if .HasDueAt}}<p>{{.DueLabel}}: <time datetime="{{.DueAt}}">{{.DueDisplay}}</time></p>{{end}}{{if .HasExpiresAt}}<p>{{.ExpiresLabel}}: <time datetime="{{.ExpiresAt}}">{{.ExpiresDisplay}}</time></p>{{end}}{{if .Download}}<p role="status"><a href="{{.Download}}">{{.DownloadLabel}}</a></p>{{end}}{{if .Success}}<p role="status">{{.Success}}</p>{{end}}{{if .CanCancel}}<h2>{{.CancelTitle}}</h2><form class="stack" method="post" action="/users/data/delete/{{.RequestID}}/cancel"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="cancel-password">{{.PasswordLabel}}</label><input class="input" id="cancel-password" name="current_password" type="password" autocomplete="current-password" required>{{if .RequireTOTP}}<label for="cancel-code">{{.CodeLabel}}</label><input class="input" id="cancel-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>{{end}}<button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.CancelTitle}}</button></form>{{end}}`))

var userDataStatusCapabilityPage = template.Must(template.New("user-data-status-capability").Parse(`<p>{{.Lead}}</p>{{if .Capability}}<p>{{.CapabilityLabel}}: <code class="long-string">{{.Capability}}</code></p><p><a href="{{.StatusURL}}">{{.StatusLink}}</a></p>{{else if .Status}}<p role="status">{{.StatusLabel}}: <strong>{{.Status}}</strong></p><p>{{.RequestIDLabel}}: <code class="long-string">{{.RequestID}}</code></p>{{else}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="status-capability">{{.CapabilityLabel}}</label><input class="input" id="status-capability" name="status_capability" type="password" autocomplete="off" required><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.Submit}}</button></form>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}`))

func (s *Server) handleUserDataExport(w http.ResponseWriter, r *http.Request) {
	identity, err := s.dataRightsIdentity(r)
	if err != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		}
		return
	}
	if identity == nil || identity.User == nil {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			http.Redirect(w, r, "/server/auth/login?redirect=%2Fusers%2Fdata%2Fexport", http.StatusSeeOther)
			return
		}
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/export/"+chi.URLParam(r, "id")) && chi.URLParam(r, "id") != "" {
		s.downloadUserDataExport(w, r, identity.User)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
			return
		}
		if !s.consumeUserReauthentication(r, model.UserIDString(identity.User.ID)) {
			s.writeReauthenticationRequired(w)
			return
		}
		id, err := s.createUserDataExport(r.Context(), identity.User)
		if err != nil {
			if errors.Is(err, errUserDataExportRateLimit) {
				s.recordMassExportBreach(r, model.UserIDString(identity.User.ID))
				writeUserJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusTooManyRequests)})
				return
			}
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		apiPrefix := strings.TrimSuffix(r.URL.Path, "/users/data/export")
		writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"request_id": id, "status_url": apiPrefix + "/users/data/requests/" + id}})
		return
	}
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			s.renderPrivatePageError(w, r, http.StatusForbidden)
			return
		}
		if !auth.VerifyPassword(r.FormValue("current_password"), identity.User.PasswordHash) {
			http.Redirect(w, r, "/users/data/export?error=identity", http.StatusSeeOther)
			return
		}
		if identity.User.TOTPEnabled {
			valid, verifyErr := s.verifyUserTOTP(r.Context(), model.UserIDString(identity.User.ID), r.FormValue("code"))
			if verifyErr != nil || !valid {
				http.Redirect(w, r, "/users/data/export?error=identity", http.StatusSeeOther)
				return
			}
		}
		id, err := s.createUserDataExport(r.Context(), identity.User)
		if err != nil {
			if errors.Is(err, errUserDataExportRateLimit) {
				s.recordMassExportBreach(r, model.UserIDString(identity.User.ID))
			}
			s.renderPrivatePageError(w, r, http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/users/data/requests/"+url.PathEscape(id)+"?requested=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.renderPrivatePageError(w, r, http.StatusMethodNotAllowed)
		return
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	errorMessage := ""
	if r.URL.Query().Get("error") == "identity" {
		errorMessage = catalog.T("user_admin.data_identity_failed", nil)
	}
	download := ""
	success := ""
	if r.URL.Query().Get("requested") == "1" {
		success = catalog.T("user_admin.data_export_requested", nil)
	}
	if r.URL.Query().Get("cancelled") == "1" {
		success = catalog.T("user_admin.data_deletion_cancelled", nil)
	}
	data := s.userDataRightsLabels(catalog, identity.User, csrf, download, errorMessage)
	data["Success"] = success
	data["Loading"] = catalog.T("common.loading", nil)
	data["ExportTitle"] = catalog.T("user_admin.data_export_title", nil)
	data["ExportButton"] = catalog.T("user_admin.data_export_button", nil)
	page := publicPageTemplateData{Title: catalog.T("user_admin.data_title", nil), Lead: catalog.T("user_admin.data_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "user-data", Title: catalog.T("user_admin.data_title", nil), Content: template.HTML(executeTemplate(userDataExportPage, data))}}}
	s.writePrivateUserPage(w, r, &page)
}

func (s *Server) handleUserDataDelete(w http.ResponseWriter, r *http.Request) {
	identity, err := s.dataRightsIdentity(r)
	if err != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		}
		return
	}
	if identity == nil || identity.User == nil {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			http.Redirect(w, r, "/server/auth/login?redirect=%2Fusers%2Fdata%2Fexport", http.StatusSeeOther)
			return
		}
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	api := strings.HasPrefix(r.URL.Path, "/api/")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		if api {
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusMethodNotAllowed)
		}
		return
	}
	if !api && (!sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r)) {
		s.renderPrivatePageError(w, r, http.StatusForbidden)
		return
	}
	username, password := strings.TrimSpace(r.FormValue("confirm_username")), r.FormValue("current_password")
	if api {
		var request struct {
			Confirm bool `json:"confirm"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if !request.Confirm {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		if !s.consumeUserReauthentication(r, model.UserIDString(identity.User.ID)) {
			s.writeReauthenticationRequired(w)
			return
		}
	} else {
		if username != identity.User.Username || !auth.VerifyPassword(password, identity.User.PasswordHash) {
			s.userDataDeleteFailure(w, r, api)
			return
		}
		if identity.User.TOTPEnabled {
			valid, verifyErr := s.verifyUserTOTP(r.Context(), model.UserIDString(identity.User.ID), r.FormValue("code"))
			if verifyErr != nil || !valid {
				s.userDataDeleteFailure(w, r, api)
				return
			}
		}
	}
	userID := model.UserIDString(identity.User.ID)
	requestStore, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		if api {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("errors.http_503_message", nil)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		}
		return
	}
	respondToExistingDeletion := func(active *model.UserDataRequest) {
		if api {
			prefix := strings.TrimSuffix(r.URL.Path, "/users/data/delete")
			writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"request_id": active.ID, "status": active.Status, "status_url": prefix + "/users/data/requests/" + active.ID, "due_at": active.DueAt}})
			return
		}
		path := prefixPagePath(requestPathPrefix(r), "/users/data/requests/"+url.PathEscape(active.ID))
		http.Redirect(w, r, path, http.StatusSeeOther)
	}
	active, activeErr := requestStore.GetActiveUserDataRequest(r.Context(), userID, "deletion")
	if activeErr == nil && active != nil {
		respondToExistingDeletion(active)
		return
	}
	if activeErr != nil && !errors.Is(activeErr, sql.ErrNoRows) {
		if api {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("errors.http_503_message", nil)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		}
		return
	}
	requestID := uuid.NewString()
	now := time.Now().UTC()
	dueAt := now.Add(24 * time.Hour)
	subjectID, err := s.userDataSubjectID(r.Context(), userID)
	if err != nil {
		if api {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("errors.http_503_message", nil)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		}
		return
	}
	request := &model.UserDataRequest{ID: requestID, UserID: userID, SubjectID: subjectID, Kind: "deletion", Status: "queued", CreatedAt: now, DueAt: &dueAt, UpdatedAt: now}
	statusStore, ok := s.Store.(store.UserDataStatusCapabilityStore)
	if !ok {
		if api {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("errors.http_503_message", nil)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		}
		return
	}
	statusCapability, statusHash, err := newUserDataStatusCapability()
	if err != nil {
		if api {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("errors.http_500_message", nil)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		}
		return
	}
	if err := statusStore.CreateUserDataRequestWithStatusCapability(r.Context(), request, statusHash, dueAt.Add(userDataRequestRetention)); err != nil {
		active, activeErr := requestStore.GetActiveUserDataRequest(r.Context(), userID, "deletion")
		if activeErr == nil && active != nil {
			respondToExistingDeletion(active)
			return
		}
		if api {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": serverAdminCatalog(r).T("errors.http_500_message", nil)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		}
		return
	}
	s.auditUserDataSubjectEvent("compliance.data_deletion_requested", subjectID, requestID, 0, "queued")
	if api {
		prefix := strings.TrimSuffix(r.URL.Path, "/users/data/delete")
		writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"request_id": requestID, "status": "queued", "status_url": prefix + "/users/data/requests/" + requestID + "/status", "status_capability": statusCapability, "due_at": dueAt}})
		return
	}
	s.renderUserDataStatusCapabilityPage(w, r, requestID, statusCapability, "", "")
}

func newUserDataStatusCapability() (string, string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(hash[:]), nil
}

func (s *Server) handleUserDataStatusCapability(w http.ResponseWriter, r *http.Request) {
	statusStore, ok := s.Store.(store.UserDataStatusCapabilityStore)
	if !ok {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	requestID := chi.URLParam(r, "request_id")
	if r.Method == http.MethodGet {
		s.renderUserDataStatusCapabilityPage(w, r, requestID, "", "", "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.renderPrivatePageError(w, r, http.StatusMethodNotAllowed)
		return
	}
	if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
		s.renderPrivatePageError(w, r, http.StatusForbidden)
		return
	}
	token := r.FormValue("status_capability")
	request, err := statusStore.GetUserDataRequestByID(r.Context(), requestID)
	if err != nil || request == nil || request.Kind != "deletion" || !terminalUserDataDeletionStatus(request.Status) {
		s.renderUserDataStatusCapabilityPage(w, r, requestID, "", "", "")
		return
	}
	hash := sha256.Sum256([]byte(token))
	consumed, err := statusStore.ConsumeUserDataStatusCapability(r.Context(), requestID, hex.EncodeToString(hash[:]), request.Status, time.Now().UTC())
	if err != nil || !consumed {
		s.renderUserDataStatusCapabilityPage(w, r, requestID, "", "", "")
		return
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	status := catalog.T("user_admin.data_status_"+request.Status, nil)
	s.renderUserDataStatusCapabilityPage(w, r, requestID, "", status, "")
}

func terminalUserDataDeletionStatus(status string) bool {
	switch status {
	case "completed", "failed", "cancelled":
		return true
	default:
		return false
	}
}

func (s *Server) renderUserDataStatusCapabilityPage(w http.ResponseWriter, r *http.Request, requestID, capability, status, errorMessage string) {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(userDataStatusCapabilityPage, map[string]string{
		"Lead":            catalog.T("user_admin.data_status_capability_lead", nil),
		"Loading":         catalog.T("common.loading", nil),
		"CapabilityLabel": catalog.T("user_admin.data_status_capability_label", nil),
		"Capability":      capability,
		"Action":          r.URL.Path,
		"CSRF":            csrf,
		"Submit":          catalog.T("submit", nil),
		"StatusLabel":     catalog.T("user_admin.data_request_status", nil),
		"Status":          status,
		"RequestIDLabel":  catalog.T("user_admin.data_request_id", nil),
		"RequestID":       requestID,
		"StatusURL":       "/users/data/requests/" + url.PathEscape(requestID) + "/status",
		"StatusLink":      catalog.T("user_admin.data_status_capability_link", nil),
		"Error":           errorMessage,
	})
	page := publicPageTemplateData{Title: catalog.T("user_admin.data_title", nil), Lead: catalog.T("user_admin.data_status_capability_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "data-status-capability", Title: catalog.T("user_admin.data_title", nil), Content: template.HTML(content)}}}
	s.writePrivateUserPage(w, r, &page)
}

func (s *Server) handleUserDataRequest(w http.ResponseWriter, r *http.Request) {
	identity, err := s.dataRightsIdentity(r)
	if err != nil || identity == nil || identity.User == nil {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	requestStore, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		}
		return
	}
	request, err := requestStore.GetUserDataRequest(r.Context(), model.UserIDString(identity.User.ID), chi.URLParam(r, "request_id"))
	if err != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": request})
		return
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	due := ""
	if request.DueAt != nil {
		due = formatRequestTime(r, *request.DueAt)
	}
	download := ""
	if request.Kind == "export" && request.Status == "ready" {
		download = "/users/data/export/" + url.PathEscape(request.ID)
	}
	expiresAt := ""
	if request.ExpiresAt != nil {
		expiresAt = formatRequestTime(r, *request.ExpiresAt)
	}
	success := ""
	if r.URL.Query().Get("requested") == "1" {
		success = catalog.T("user_admin.data_export_requested", nil)
	}
	kind := catalog.T("user_admin.data_kind_"+request.Kind, nil)
	status := catalog.T("user_admin.data_status_"+request.Status, nil)
	failed := ""
	if request.Status == "failed" {
		failed = catalog.T("user_admin.data_request_failed", nil)
	}
	content := executeTemplate(userDataRequestPage, map[string]any{"KindLabel": catalog.T("user_admin.data_request_kind", nil), "Kind": kind, "Loading": catalog.T("common.loading", nil), "RequestIDLabel": catalog.T("user_admin.data_request_id", nil), "RequestID": request.ID, "StatusLabel": catalog.T("user_admin.data_request_status", nil), "Status": status, "DueLabel": catalog.T("user_admin.data_request_due", nil), "DueAt": due, "DueDisplay": func() string {
		if request.DueAt == nil {
			return ""
		}
		return FormatTime(r, *request.DueAt, catalog.Meta.Language)
	}(), "HasDueAt": due != "", "ExpiresAt": expiresAt, "ExpiresDisplay": func() string {
		if request.ExpiresAt == nil {
			return ""
		}
		return FormatTime(r, *request.ExpiresAt, catalog.Meta.Language)
	}(), "HasExpiresAt": expiresAt != "", "Download": download, "DownloadLabel": catalog.T("user_admin.data_download", nil), "ExpiresLabel": catalog.T("user_admin.data_request_expires", nil), "Success": success, "Failure": failed, "CanCancel": request.Kind == "deletion" && request.Status == "queued", "CSRF": csrf, "CancelTitle": catalog.T("user_admin.data_cancel_request", nil), "PasswordLabel": catalog.T("user_admin.data_confirm_password", nil), "CodeLabel": catalog.T("user_admin.data_confirm_code", nil), "RequireTOTP": identity.User.TOTPEnabled})
	page := publicPageTemplateData{Title: catalog.T("user_admin.data_title", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "user-data-request", Title: catalog.T("user_admin.data_title", nil), Content: template.HTML(content)}}}
	s.writePrivateUserPage(w, r, &page)
}

func (s *Server) handleUserDataDeletionCancel(w http.ResponseWriter, r *http.Request) {
	identity, err := s.dataRightsIdentity(r)
	if err != nil || identity == nil || identity.User == nil {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	api := strings.HasPrefix(r.URL.Path, "/api/")
	if !api && (!sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r)) {
		s.renderPrivatePageError(w, r, http.StatusForbidden)
		return
	}
	if api {
		var input map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if len(input) != 0 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if !s.consumeUserReauthentication(r, model.UserIDString(identity.User.ID)) {
			s.writeReauthenticationRequired(w)
			return
		}
	} else {
		password, code := r.FormValue("current_password"), r.FormValue("code")
		if !auth.VerifyPassword(password, identity.User.PasswordHash) {
			s.userDataDeleteFailure(w, r, api)
			return
		}
		if identity.User.TOTPEnabled {
			valid, verifyErr := s.verifyUserTOTP(r.Context(), model.UserIDString(identity.User.ID), code)
			if verifyErr != nil || !valid {
				s.userDataDeleteFailure(w, r, api)
				return
			}
		}
	}
	requestStore, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		if api {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		}
		return
	}
	cancelled, err := requestStore.CancelUserDataDeletion(r.Context(), model.UserIDString(identity.User.ID), chi.URLParam(r, "request_id"))
	if err != nil || !cancelled {
		if api {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		} else {
			s.renderPrivatePageError(w, r, http.StatusConflict)
		}
		return
	}
	if api {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "cancelled"}})
		return
	}
	http.Redirect(w, r, "/users/data/export?cancelled=1", http.StatusSeeOther)
}

func (s *Server) processPrivacyRequests(ctx context.Context) error {
	requestStore, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		return errors.New("data request store is unavailable")
	}
	if err := s.processDueUserDataExports(ctx, requestStore); err != nil {
		return err
	}
	requests, err := requestStore.ClaimDueUserDataDeletions(ctx, time.Now().UTC(), privacyRequestWorkerID())
	if err != nil {
		return err
	}
	for _, request := range requests {
		subjectID := request.SubjectID
		if subjectID == "" {
			subjectID, err = s.userDataSubjectID(ctx, request.UserID)
			if err != nil {
				return err
			}
		}
		exportIDs, err := requestStore.ListUserDataExportIDs(ctx, request.UserID)
		if err != nil {
			return err
		}
		cleanupStore, cleanupAvailable := s.Store.(store.UserDataCleanupStore)
		if !cleanupAvailable {
			if updateErr := requestStore.FailUserDataDeletion(ctx, request.ID, "deletion_failed"); updateErr != nil {
				return updateErr
			}
			continue
		}
		deletedCount, anonymizedCount, err := cleanupStore.CompleteUserDataDeletionWithCleanup(ctx, request.ID, request.UserID, s.encryptPrivacyCleanupReference)
		if err != nil {
			if updateErr := requestStore.FailUserDataDeletion(ctx, request.ID, "deletion_failed"); updateErr != nil {
				return errors.Join(err, updateErr)
			}
			continue
		}
		for _, exportID := range exportIDs {
			if err := os.Remove(s.userDataExportPath(exportID)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		s.clearUserDataExportRateState(request.UserID)
		completed, lookupErr := requestStore.GetUserDataRequestByID(ctx, request.ID)
		if lookupErr == nil && completed != nil && completed.Status == "completed" {
			s.auditUserDataDeletionCompleted(subjectID, request.ID, deletedCount, anonymizedCount)
		}
	}
	return nil
}

func (s *Server) cleanupUserPrivacyRequests(ctx context.Context) error {
	requestStore, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		return errors.New("data request store is unavailable")
	}
	expired, err := requestStore.ExpireUserDataExports(ctx, time.Now().UTC())
	if err != nil {
		return err
	}
	for _, request := range expired {
		if err := os.Remove(s.userDataExportPath(request.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		s.auditUserDataSubjectEvent("compliance.data_export_expired", request.SubjectID, request.ID, int(request.FileSize), "expired")
	}
	if err := requestStore.DeleteTerminalUserDataRequests(ctx, time.Now().UTC().Add(-userDataRequestRetention)); err != nil {
		return err
	}
	return nil
}

func (s *Server) processDueUserDataDeletions(ctx context.Context) error {
	if err := s.processPrivacyRequests(ctx); err != nil {
		return err
	}
	if err := s.processPrivacyCleanupOutbox(ctx); err != nil {
		return err
	}
	return s.cleanupUserPrivacyRequests(ctx)
}

func (s *Server) encryptPrivacyCleanupReference(registryEntry, reference string) (string, error) {
	key := s.currentEncryptionKey()
	if len(key) == 0 {
		return "", errors.New("privacy cleanup encryption is unavailable")
	}
	sealed, err := encryptAEADEnvelope(key, []byte(reference), []byte("privacy-cleanup:"+registryEntry))
	if err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func (s *Server) decryptPrivacyCleanupReference(registryEntry, encrypted string) (string, error) {
	sealed, err := base64.RawStdEncoding.DecodeString(encrypted)
	if err != nil {
		return "", errors.New("privacy cleanup reference is malformed")
	}
	keys := [][]byte{s.currentEncryptionKey(), s.previousEncryptionKeyForRead()}
	for _, key := range keys {
		if len(key) == 0 {
			continue
		}
		plaintext, decryptErr := decryptAEADEnvelope(key, sealed, []byte("privacy-cleanup:"+registryEntry))
		if decryptErr == nil {
			return string(plaintext), nil
		}
	}
	return "", errors.New("privacy cleanup reference could not be decrypted")
}

func (s *Server) processPrivacyCleanupOutbox(ctx context.Context) error {
	cleanupStore, ok := s.Store.(store.UserDataCleanupStore)
	if !ok {
		return errors.New("privacy cleanup outbox is unavailable")
	}
	requestStore, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		return errors.New("privacy request store is unavailable")
	}
	entries, err := cleanupStore.ClaimDuePrivacyCleanup(ctx, time.Now().UTC(), privacyRequestWorkerID(), 100)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		reference, cleanupErr := s.decryptPrivacyCleanupReference(entry.RegistryEntry, entry.ReferenceEnc)
		if cleanupErr == nil {
			switch entry.CleanupAction {
			case "avatar_file":
				cleanupErr = s.removeUserAvatarReference(reference)
			case "server_db_delete":
				cleanupErr = cleanupStore.DeleteRegisteredServerUserData(ctx, entry.RegistryEntry, reference)
			default:
				cleanupErr = fmt.Errorf("unsupported privacy cleanup action %q", entry.CleanupAction)
			}
		}
		if cleanupErr != nil {
			if err := cleanupStore.RetryPrivacyCleanup(ctx, entry.ID, time.Now().UTC(), "cleanup_failed"); err != nil {
				return errors.Join(cleanupErr, err)
			}
			if entry.Attempts == 3 && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("privacy cleanup failed for registry=%s action=%s after %d attempts", entry.RegistryEntry, entry.CleanupAction, entry.Attempts)
			}
			continue
		}
		if err := cleanupStore.CompletePrivacyCleanup(ctx, entry.ID); err != nil {
			return err
		}
		request, err := requestStore.GetUserDataRequestByID(ctx, entry.RequestID)
		if err == nil && request != nil && request.Status == "completed" {
			s.auditUserDataSubjectEvent("compliance.data_deletion_completed", request.SubjectID, request.ID, 0, "completed")
		}
	}
	return nil
}

func (s *Server) removeUserAvatarReference(reference string) error {
	if s.DataDir == "" || !strings.HasPrefix(reference, "/uploads/avatars/") {
		return errors.New("avatar cleanup reference is invalid")
	}
	cleaned := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(reference, "/")))
	if cleaned == "." || filepath.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return errors.New("avatar cleanup reference is unsafe")
	}
	avatarRoot := filepath.Join(s.DataDir, "uploads", "avatars")
	fullPath := filepath.Join(s.DataDir, cleaned)
	relative, err := filepath.Rel(avatarRoot, fullPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return errors.New("avatar cleanup reference escapes its storage directory")
	}
	baseName := filepath.Base(relative)
	if !strings.HasPrefix(baseName, "user_") || !strings.HasSuffix(baseName, "_256.png") {
		return errors.New("avatar cleanup reference has an unsupported filename")
	}
	userID := strings.TrimSuffix(strings.TrimPrefix(baseName, "user_"), "_256.png")
	if _, err := strconv.ParseInt(userID, 10, 64); err != nil {
		return errors.New("avatar cleanup reference has an invalid owner")
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(avatarRoot, fmt.Sprintf("user_%s_%s.png", userID, size))
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Server) processDueUserDataExports(ctx context.Context, requestStore store.UserDataRequestStore) error {
	now := time.Now().UTC()
	failed, err := requestStore.RecoverStaleUserDataExports(ctx, now)
	if err != nil {
		return err
	}
	for _, request := range failed {
		if err := s.removeUserDataExportFile(request.ID); err != nil {
			return err
		}
		s.auditUserDataSubjectEvent("compliance.data_export_failed", request.SubjectID, request.ID, 0, "worker_lost")
	}
	requests, err := requestStore.ClaimQueuedUserDataExports(ctx, now, privacyRequestWorkerID())
	if err != nil {
		return err
	}
	for _, request := range requests {
		user, err := s.Store.GetUser(ctx, request.UserID)
		if err != nil || user == nil {
			if removeErr := s.removeUserDataExportFile(request.ID); removeErr != nil {
				return removeErr
			}
			if failErr := requestStore.SetUserDataExportFailed(ctx, request.ID, "subject_unavailable"); failErr != nil {
				return errors.Join(err, failErr)
			}
			continue
		}
		payload, err := s.buildUserDataExport(ctx, user)
		if err == nil {
			err = s.writeEncryptedUserDataExport(request.ID, payload)
		}
		if err != nil {
			if removeErr := s.removeUserDataExportFile(request.ID); removeErr != nil {
				return removeErr
			}
			if failErr := requestStore.SetUserDataExportFailed(ctx, request.ID, "export_failed"); failErr != nil {
				return errors.Join(err, failErr)
			}
			s.auditUserDataSubjectEvent("compliance.data_export_failed", request.SubjectID, request.ID, 0, "failed")
			continue
		}
		readyAt := time.Now().UTC()
		expiresAt := readyAt.Add(userDataExportTTL)
		if err := requestStore.SetUserDataExportReady(ctx, request.ID, request.UserID, int64(len(payload)), readyAt, expiresAt); err != nil {
			_ = os.Remove(s.userDataExportPath(request.ID))
			return err
		}
		s.auditUserDataSubjectEvent("compliance.data_export_completed", request.SubjectID, request.ID, len(payload), "ready")
	}
	return nil
}

func (s *Server) removeUserDataExportFile(requestID string) error {
	err := os.Remove(s.userDataExportPath(requestID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func privacyRequestWorkerID() string {
	workerID, err := os.Hostname()
	if err != nil || strings.TrimSpace(workerID) == "" {
		return "local"
	}
	return workerID
}

func (s *Server) dataRightsIdentity(r *http.Request) (*pageIdentity, error) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		token, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
		if !ok || token.Admin || token.UserID == "" {
			return nil, nil
		}
		user, err := s.Store.GetUser(r.Context(), token.UserID)
		if err != nil || user == nil {
			return nil, err
		}
		return &pageIdentity{User: user}, nil
	}
	if identity := pageIdentityFromRequest(r); identity != nil {
		return identity, nil
	}
	return s.resolvePageIdentity(r)
}

func (s *Server) createUserDataExport(ctx context.Context, user *model.User) (string, error) {
	userID := model.UserIDString(user.ID)
	requestStore, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		return "", errors.New("data request store is unavailable")
	}
	active, err := requestStore.GetActiveUserDataRequest(ctx, userID, "export")
	if err == nil && active != nil {
		return active.ID, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	now := time.Now().UTC()
	rateKey := userDataExportRateKey{server: s, userID: userID}
	userExports.Lock()
	requests := userExports.requests[rateKey]
	kept := requests[:0]
	for _, requested := range requests {
		if now.Sub(requested) < userDataExportWindow {
			kept = append(kept, requested)
		}
	}
	if len(kept) >= userDataExportThreshold {
		userExports.requests[rateKey] = kept
		lastAlert := userExports.alerts[rateKey]
		alert := lastAlert.IsZero() || now.Sub(lastAlert) >= userDataExportWindow
		if alert {
			userExports.alerts[rateKey] = now
		}
		userExports.Unlock()
		if alert {
			if subjectID, subjectErr := s.userDataSubjectID(ctx, userID); subjectErr == nil {
				s.auditUserDataSubjectEvent("security.mass_data_export", subjectID, "", 0, "blocked")
			}
			s.alertMassUserDataExport(user.ID)
		}
		return "", errUserDataExportRateLimit
	}
	userExports.requests[rateKey] = append(kept, now)
	userExports.Unlock()
	id := uuid.NewString()
	subjectID, err := s.userDataSubjectID(ctx, userID)
	if err != nil {
		return "", err
	}
	request := &model.UserDataRequest{ID: id, UserID: userID, SubjectID: subjectID, Kind: "export", Status: "queued", CreatedAt: now, UpdatedAt: now}
	if err := requestStore.CreateUserDataRequest(ctx, request); err != nil {
		active, activeErr := requestStore.GetActiveUserDataRequest(ctx, userID, "export")
		if activeErr == nil && active != nil {
			return active.ID, nil
		}
		return "", err
	}
	s.auditUserDataSubjectEvent("compliance.data_export_requested", subjectID, id, 0, "queued")
	return id, nil
}

func (s *Server) buildUserDataExport(ctx context.Context, user *model.User) ([]byte, error) {
	userID := model.UserIDString(user.ID)
	document := userDataExportDocument{Format: 1, ExportedAt: time.Now().UTC(), Profile: map[string]any{"id": user.ID, "username": user.Username, "email": user.Email, "email_verified": user.EmailVerified, "notification_email": user.NotificationEmail, "notification_email_verified": user.NotificationEmailVerified, "display_name": user.DisplayName, "bio": user.Bio, "location": user.Location, "website": user.Website, "avatar_url": user.AvatarURL, "avatar_type": user.AvatarType, "timezone": user.Timezone, "language": user.Language, "visibility": user.Visibility, "role": user.Role, "source": user.Source, "external_id": user.ExternalID, "groups": user.Groups, "last_sync": user.LastSync, "approved": user.Approved, "disabled": user.Disabled, "two_factor_enabled": user.TOTPEnabled, "created_at": user.CreatedAt, "updated_at": user.UpdatedAt, "last_login": user.LastLogin}}
	if strings.HasPrefix(user.AvatarURL, "/uploads/avatars/") {
		if s.DataDir == "" {
			return nil, errors.New("avatar storage is unavailable")
		}
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			name := fmt.Sprintf("user_%s_%s.png", model.UserIDString(user.ID), size)
			asset, err := os.ReadFile(filepath.Join(s.DataDir, "uploads", "avatars", name))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			document.ProfileAssets = append(document.ProfileAssets, userDataExportAsset{Filename: name, ContentType: "image/png", DataBase64: base64.StdEncoding.EncodeToString(asset)})
		}
	}
	devices, err := s.Store.GetUserDevices(ctx, userID)
	if err != nil {
		return nil, err
	}
	document.Devices = devices
	for offset := 0; ; offset += 500 {
		page, err := s.Store.GetUserSpeedTests(ctx, userID, 500, offset)
		if err != nil {
			return nil, err
		}
		document.SpeedTests = append(document.SpeedTests, page...)
		if len(page) < 500 {
			break
		}
	}
	settingsStore, ok := s.Store.(store.UserSettingsReader)
	if !ok {
		return nil, errors.New("user settings export is unavailable")
	}
	document.Settings, err = settingsStore.GetUserSettings(ctx, userID)
	if err != nil {
		return nil, err
	}
	activityStore, ok := s.Store.(store.UserDataActivityExportStore)
	if !ok {
		return nil, errors.New("user activity export is unavailable")
	}
	document.LoginActivity, err = activityStore.ListUserLoginActivityForExport(ctx, userID)
	if err != nil {
		return nil, err
	}
	document.APIDailyUsage, err = activityStore.ListUserAPIDailyActivityForExport(ctx, userID)
	if err != nil {
		return nil, err
	}
	tokens, err := s.Store.GetUserAPITokens(ctx, userID)
	if err != nil {
		return nil, err
	}
	document.APITokens = make([]map[string]any, 0, len(tokens))
	for _, token := range tokens {
		document.APITokens = append(document.APITokens, map[string]any{"id": token.ID, "name": token.Name, "scope": token.Scope, "token_prefix": token.TokenPrefix, "created_at": token.CreatedAt, "last_used": token.LastUsed, "expires_at": token.ExpiresAt})
	}
	consentStore, ok := s.Store.(store.UserConsentStore)
	if !ok {
		return nil, errors.New("consent history export is unavailable")
	}
	document.ConsentHistory, err = consentStore.ListUserConsents(ctx, userID)
	if err != nil {
		return nil, err
	}
	document.ConsentHistory = append([]store.UserConsentRecord{}, document.ConsentHistory...)
	notifications, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		return nil, errors.New("notification export is unavailable")
	}
	document.Notifications, err = notifications.GetUserNotifications(ctx, userID, 100)
	if err != nil {
		return nil, err
	}
	document.Notifications = append([]*model.Notification{}, document.Notifications...)
	ownershipStore, ok := s.Store.(store.UserDataExportResourcesStore)
	if !ok {
		return nil, errors.New("registered user resource export is unavailable")
	}
	document.OwnedResources, err = ownershipStore.ListUserDataExportResources(ctx, userID)
	if err != nil {
		return nil, err
	}
	payload, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return payload, nil
}

func (s *Server) alertMassUserDataExport(userID any) {
	if s.EmailService == nil || !s.EmailService.Available() || s.Config == nil {
		return
	}
	recipient := strings.TrimSpace(s.Config.Server.Contact.Admin.Email)
	if recipient == "" {
		return
	}
	if err := s.EmailService.SendMessage(recipient, "", "High data export request volume", "A user account exceeded the configured data export request threshold. User ID: "+model.UserIDString(userID)+". Review the audit log."); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("mass data export alert delivery failed for user_id=%s: %v\n", model.UserIDString(userID), err)
	}
}

func (s *Server) downloadUserDataExport(w http.ResponseWriter, r *http.Request, user *model.User) {
	id := chi.URLParam(r, "id")
	requestStore, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		http.NotFound(w, r)
		return
	}
	request, err := requestStore.GetUserDataRequest(r.Context(), model.UserIDString(user.ID), id)
	if err != nil || request == nil {
		s.recordFileAccessAnomaly(r, model.UserIDString(user.ID), id)
		http.NotFound(w, r)
		return
	}
	if request.Kind != "export" || request.Status != "ready" || request.ExpiresAt == nil || !request.ExpiresAt.After(time.Now()) {
		http.NotFound(w, r)
		return
	}
	payload, err := s.readEncryptedUserDataExport(id)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="casspeed-data-export.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(payload); err != nil {
		return
	}
	s.auditUserDataSubjectEvent("compliance.data_export_downloaded", request.SubjectID, id, len(payload), "downloaded")
}

func (s *Server) purgeUserDataExports(userID string) {
	if requestStore, ok := s.Store.(store.UserDataRequestStore); ok {
		ids, err := requestStore.ListUserDataExportIDs(context.Background(), userID)
		if err == nil {
			for _, id := range ids {
				_ = os.Remove(s.userDataExportPath(id))
			}
		}
		_ = requestStore.ExpireUserDataExportsForUser(context.Background(), userID)
	}
	s.clearUserDataExportRateState(userID)
}

func (s *Server) clearUserDataExportRateState(userID string) {
	userExports.Lock()
	delete(userExports.requests, userDataExportRateKey{server: s, userID: userID})
	delete(userExports.alerts, userDataExportRateKey{server: s, userID: userID})
	userExports.Unlock()
}

func (s *Server) userDataExportPath(id string) string {
	parsed, err := uuid.Parse(id)
	if err != nil || parsed.String() != id || s.DataDir == "" {
		return ""
	}
	return filepath.Join(s.DataDir, "exports", id+".enc")
}

func (s *Server) writeEncryptedUserDataExport(id string, payload []byte) error {
	path := s.userDataExportPath(id)
	key := s.currentEncryptionKey()
	if path == "" || len(key) != 32 {
		return errors.New("data export encryption is unavailable")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := aead.Seal(nonce, nonce, payload, nil)
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".export-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(sealed); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func (s *Server) readEncryptedUserDataExport(id string) ([]byte, error) {
	path := s.userDataExportPath(id)
	key := s.currentEncryptionKey()
	if path == "" || len(key) != 32 {
		return nil, errors.New("data export encryption is unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errors.New("data export file permissions are invalid")
	}
	sealed, err := io.ReadAll(io.LimitReader(file, 64<<20))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("data export file is incomplete")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err == nil {
		return plaintext, nil
	}
	previous := s.previousEncryptionKeyForRead()
	if len(previous) == 32 {
		plaintext, previousErr := decryptAEADEnvelope(previous, sealed, nil)
		if previousErr != nil {
			return nil, previousErr
		}
		if reencrypted, encryptErr := encryptAEADEnvelope(key, plaintext, nil); encryptErr == nil {
			if writeErr := writeSyncedPrivateFileExact(path, reencrypted); writeErr != nil {
				return nil, writeErr
			}
		}
		return plaintext, nil
	}
	return nil, err
}

func (s *Server) userDataDeleteFailure(w http.ResponseWriter, r *http.Request, api bool) {
	if api {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	http.Redirect(w, r, "/users/data/export?error=identity", http.StatusSeeOther)
}

func (s *Server) userDataRightsLabels(catalog *i18n.Catalog, user *model.User, csrf, download, errorMessage string) map[string]any {
	return map[string]any{"Lead": catalog.T("user_admin.data_lead", nil), "Loading": catalog.T("common.loading", nil), "Download": download, "DownloadLabel": catalog.T("user_admin.data_download", nil), "DeleteTitle": catalog.T("user_admin.data_delete_title", nil), "DeleteWarning": catalog.T("user_admin.data_delete_warning", nil), "Error": errorMessage, "CSRF": csrf, "UsernameLabel": catalog.T("user_admin.data_confirm_username", nil), "PasswordLabel": catalog.T("user_admin.data_confirm_password", nil), "CodeLabel": catalog.T("user_admin.data_confirm_code", nil), "RequireTOTP": user.TOTPEnabled, "DeleteButton": catalog.T("user_admin.data_delete_button", nil), "Cancel": catalog.T("common.cancel", nil)}
}

func (s *Server) userDataSubjectID(ctx context.Context, userID string) (string, error) {
	subjectStore, ok := s.Store.(store.UserDataSubjectStore)
	if !ok {
		return "", errors.New("opaque data subject identifiers are unavailable")
	}
	return subjectStore.GetOrCreateUserDataSubjectID(ctx, userID)
}

func (s *Server) auditUserDataSubjectEvent(event, subjectID, requestID string, size int, state string) {
	if s.Logger == nil || s.Logger.Audit == nil {
		return
	}
	if subjectID == "" {
		return
	}
	entry, err := json.Marshal(map[string]any{"event": event, "subject_id": subjectID, "request_id": requestID, "state": state, "file_size": size, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
	if err == nil {
		s.Logger.Audit.Printf("%s\n", entry)
	}
}

func (s *Server) auditUserDataDeletionCompleted(subjectID, requestID string, deletedCount, anonymizedCount int) {
	if s.Logger == nil || s.Logger.Audit == nil || subjectID == "" {
		return
	}
	entry, err := json.Marshal(map[string]any{"event": "compliance.data_deletion_completed", "subject_id": subjectID, "request_id": requestID, "state": "completed", "deleted_count": deletedCount, "anonymized_count": anonymizedCount, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
	if err == nil {
		s.Logger.Audit.Printf("%s\n", entry)
	}
}
