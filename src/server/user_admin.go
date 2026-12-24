package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

var userAdminTemplate = template.Must(template.New("user-admin").Parse(`<p>{{.Message}}</p><p><a href="{{.InvitesURL}}">{{.InviteCodes}}</a></p><form class="stack" method="get" action="{{.Path}}"><label for="user-search">{{.SearchLabel}}</label><input class="input" id="user-search" name="q" value="{{.Search}}"><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.SearchButton}}</button></form><h2>{{.CreateTitle}}</h2><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="new-username">{{.UsernameLabel}}</label><input class="input" id="new-username" name="username" minlength="2" maxlength="39" required><label for="new-email">{{.EmailLabel}}</label><input class="input" id="new-email" name="email" type="email" required><button class="btn" type="submit" name="delivery" value="invite" data-loading-text="{{$.Loading}}">{{.CreateInvite}}</button><button class="btn" type="submit" name="delivery" value="direct" data-loading-text="{{$.Loading}}">{{.CreateDirect}}</button></form>{{if .Link}}<p role="status">{{.LinkLabel}}: <a href="{{.Link}}">{{.Link}}</a></p>{{end}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">{{.IDLabel}}</th><th scope="col">{{.UsernameLabel}}</th><th scope="col">{{.EmailLabel}}</th><th scope="col">{{.StatusLabel}}</th><th scope="col">{{.CreatedLabel}}</th><th scope="col">{{.ActionsLabel}}</th></tr></thead><tbody>{{range .Users}}<tr><td>{{.ID}}</td><td><a class="table-action-link" href="{{$.Path}}/{{.ID}}">{{.Username}}</a></td><td>{{.Email}}</td><td>{{.Status}}</td><td>{{.CreatedAt}}</td><td><form class="stack" method="post" action="{{$.Path}}/{{.ID}}/{{.Action}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}">{{if .ConfirmAction}}<button class="btn btn-danger" type="button" popovertarget="suspend-user-{{.ID}}">{{.ActionLabel}}</button><div id="suspend-user-{{.ID}}" popover aria-labelledby="suspend-user-title-{{.ID}}"><h3 id="suspend-user-title-{{.ID}}">{{.ActionLabel}}</h3><p>{{$.UsernameLabel}}: {{.Username}}</p><button class="btn btn-secondary" type="button" popovertarget="suspend-user-{{.ID}}" popovertargetaction="hide">{{$.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{$.Confirm}}</button></div>{{else}}<button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{.ActionLabel}}</button>{{end}}</form><form class="stack" method="post" action="{{$.Path}}/{{.ID}}/sessions/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-danger" type="button" popovertarget="revoke-user-sessions-{{.ID}}">{{$.RevokeSessions}}</button><div id="revoke-user-sessions-{{.ID}}" popover aria-labelledby="revoke-user-sessions-title-{{.ID}}"><h3 id="revoke-user-sessions-title-{{.ID}}">{{$.RevokeSessions}}</h3><p>{{$.UsernameLabel}}: {{.Username}}</p><button class="btn btn-secondary" type="button" popovertarget="revoke-user-sessions-{{.ID}}" popovertargetaction="hide">{{$.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{$.Confirm}}</button></div></form><a class="table-action-link" href="{{$.Path}}/{{.ID}}">{{$.Details}}</a></td></tr>{{else}}<tr><td colspan="6">{{$.NoUsers}}</td></tr>{{end}}</tbody></table></div><nav aria-label="{{.PageNav}}">{{if .Previous}}<a href="{{.Previous}}">{{$.PreviousLabel}}</a>{{end}} {{if .Next}}<a href="{{.Next}}">{{$.NextLabel}}</a>{{end}}</nav>`))

var userAdminDetailTemplate = template.Must(template.New("user-admin-detail").Parse(`<dl><dt>{{.UsernameLabel}}</dt><dd>{{.Username}}</dd><dt>{{.EmailLabel}}</dt><dd>{{.Email}}</dd><dt>{{.StatusLabel}}</dt><dd>{{.Status}}</dd><dt>{{.RoleLabel}}</dt><dd>{{.Role}}</dd><dt>{{.TwoFactorLabel}}</dt><dd>{{.TOTP}}</dd><dt>{{.LastLoginLabel}}</dt><dd>{{.LastLogin}}</dd></dl><form class="stack" method="post" action="{{.Path}}/{{.ID}}/{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">{{if .ConfirmAction}}<button class="btn btn-danger" type="button" popovertarget="suspend-user-detail">{{.ActionLabel}}</button><div id="suspend-user-detail" popover aria-labelledby="suspend-user-detail-title"><h3 id="suspend-user-detail-title">{{.ActionLabel}}</h3><p>{{.UsernameLabel}}: {{.Username}}</p><button class="btn btn-secondary" type="button" popovertarget="suspend-user-detail" popovertargetaction="hide">{{.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.Confirm}}</button></div>{{else}}<button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{.ActionLabel}}</button>{{end}}</form><form class="stack" method="post" action="{{.Path}}/{{.ID}}/role"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="user-role">{{.RoleLabel}}</label><select id="user-role" name="role" required>{{range .Roles}}<option value="{{.Value}}"{{if .Selected}} selected{{end}}>{{.Label}}</option>{{end}}</select><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{.RoleSave}}</button></form><form class="stack" method="post" action="{{.Path}}/{{.ID}}/sessions/revoke"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-danger" type="button" popovertarget="revoke-user-sessions-detail">{{.RevokeSessions}}</button><div id="revoke-user-sessions-detail" popover aria-labelledby="revoke-user-sessions-detail-title"><h3 id="revoke-user-sessions-detail-title">{{.RevokeSessions}}</h3><p>{{.UsernameLabel}}: {{.Username}}</p><button class="btn btn-secondary" type="button" popovertarget="revoke-user-sessions-detail" popovertargetaction="hide">{{.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.Confirm}}</button></div></form><h2>{{.PasswordReset}}</h2><p>{{.PasswordResetInfo}} {{.Email}}</p><form class="stack" method="post" action="{{.Path}}/{{.ID}}/password-reset"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="password-reset-reason">{{.PasswordResetReason}}</label><textarea class="input" id="password-reset-reason" name="reason" minlength="10" maxlength="500" required></textarea><button class="btn btn-danger" type="button" popovertarget="password-reset-detail">{{.PasswordReset}}</button><div id="password-reset-detail" popover aria-labelledby="password-reset-detail-title"><h3 id="password-reset-detail-title">{{.PasswordReset}}</h3><p>{{.PasswordResetInfo}} {{.Email}} {{.PasswordResetPrivacy}}</p><button class="btn btn-secondary" type="button" popovertarget="password-reset-detail" popovertargetaction="hide">{{.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.Confirm}}</button></div></form><h2>{{.DeleteUser}}</h2><p>{{.DeleteWarning}}</p><form class="stack" method="post" action="{{.Path}}/{{.ID}}/delete"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="delete-confirm">{{.UsernameConfirmation}}</label><input class="input" id="delete-confirm" name="confirm" autocomplete="off" required><button class="btn btn-danger" type="button" popovertarget="delete-user-detail">{{.DeleteUser}}</button><div id="delete-user-detail" popover aria-labelledby="delete-user-detail-title"><h3 id="delete-user-detail-title">{{.DeleteUser}}</h3><p>{{.DeleteWarning}}</p><button class="btn btn-secondary" type="button" popovertarget="delete-user-detail" popovertargetaction="hide">{{.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.Confirm}}</button></div></form><p><a href="{{.Path}}">{{.Back}}</a></p>`))

var userAdminActivityTemplate = template.Must(template.New("user-admin-activity").Parse(`<p><strong>{{.RoleLabel}}:</strong> {{.Role}}</p><section aria-labelledby="login-activity-title"><h2 id="login-activity-title">{{.LoginActivityLabel}}</h2>{{if .Logins}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">{{.ActivityTimeLabel}}</th><th scope="col">{{.ActivityResultLabel}}</th></tr></thead><tbody>{{range .Logins}}<tr><td>{{.At}}</td><td>{{.Result}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>{{.NoLoginActivityLabel}}</p>{{end}}</section><section aria-labelledby="api-activity-title"><h2 id="api-activity-title">{{.APIActivityLabel}}</h2>{{if not .HasAPIActivity}}<p>{{.NoAPIActivityLabel}}</p>{{end}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">{{.ActivityDateLabel}}</th><th scope="col">{{.RequestCountLabel}}</th></tr></thead><tbody>{{range .APIRequests}}<tr><td>{{.Date}}</td><td>{{.Count}}</td></tr>{{end}}</tbody></table></div></section>`))

var userActivationTemplate = template.Must(template.New("user-activation").Parse(`<p>{{.Message}}</p>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="activation-password">{{.ChoosePassword}}</label><input class="input" id="activation-password" type="password" name="password" autocomplete="new-password" minlength="8" required><label for="activation-confirm">{{.ConfirmPassword}}</label><input class="input" id="activation-confirm" type="password" name="confirm_password" autocomplete="new-password" minlength="8" required><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Activate}}</button></form>`))

var userInvitesTemplate = template.Must(template.New("user-invites").Parse(`<h2>{{.GenerateTitle}}</h2>{{if .Link}}<p role="status">{{.LinkLabel}}: <a href="{{.Link}}">{{.Link}}</a></p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="invite-username">{{.UsernameLabel}}</label><input class="input" id="invite-username" name="username" autocomplete="username" required><label for="invite-role">{{.RoleLabel}}</label><select id="invite-role" name="role">{{range .Roles}}<option value="{{.Value}}" {{if .Selected}}selected{{end}}>{{.Label}}</option>{{end}}</select><label for="invite-expiry">{{.ExpiryLabel}}</label><input class="input" id="invite-expiry" name="expires_at" type="datetime-local" value="{{.ExpiryDefault}}" required><small>{{.ExpiryUTC}}</small><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.GenerateInvite}}</button></form><h2>{{.InviteListTitle}}</h2>{{if .Invites}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">{{.UsernameLabel}}</th><th scope="col">{{.RoleLabel}}</th><th scope="col">{{.StatusLabel}}</th><th scope="col">{{.UsesLabel}}</th><th scope="col">{{.ExpiryLabel}}</th><th scope="col">{{.ActionsLabel}}</th></tr></thead><tbody>{{range .Invites}}<tr><td>{{.Username}}</td><td>{{.Role}}</td><td>{{.Status}}</td><td>{{.UseCount}} / 1</td><td>{{.ExpiresAt}}</td><td>{{if eq .Status "active"}}<form class="stack" method="post" action="{{$.Path}}/{{.ID}}/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-danger" type="button" popovertarget="revoke-invite-{{.ID}}">{{$.RevokeLabel}}</button><div id="revoke-invite-{{.ID}}" popover aria-labelledby="revoke-invite-title-{{.ID}}"><h3 id="revoke-invite-title-{{.ID}}">{{$.RevokeLabel}}</h3><p>{{$.UsernameLabel}}: {{.Username}}</p><button class="btn btn-secondary" type="button" popovertarget="revoke-invite-{{.ID}}" popovertargetaction="hide">{{$.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{$.Confirm}}</button></div></form>{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>{{.NoInvites}}</p>{{end}}<p><a href="{{.BackURL}}">{{.Back}}</a></p>`))

var userInviteAcceptanceTemplate = template.Must(template.New("user-invite-acceptance").Parse(`<p>{{.InviteLead}}</p><form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="invite-username">{{.UsernameLabel}}</label><input class="input" id="invite-username" value="{{.Username}}" autocomplete="username" readonly><input type="hidden" name="username" value="{{.Username}}"><label for="invite-email">{{.EmailLabel}}</label><input class="input" id="invite-email" name="email" type="email" autocomplete="email" required><label for="invite-password">{{.ChoosePassword}}</label><input class="input" id="invite-password" name="password" type="password" autocomplete="new-password" minlength="8" required><label for="invite-confirm">{{.ConfirmPassword}}</label><input class="input" id="invite-confirm" name="confirm_password" type="password" autocomplete="new-password" minlength="8" required><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.AcceptInvite}}</button></form>`))

var verificationResendTemplate = template.Must(template.New("verification-resend").Parse(`<p>{{.Lead}}</p>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}<form class="stack" method="post" action="/server/auth/verify/resend"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="resend-email">{{.EmailLabel}}</label><input class="input" id="resend-email" name="email" type="email" autocomplete="email" required><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Button}}</button></form>`))

type userAdminRow struct {
	ID            any    `json:"id"`
	Username      string `json:"username"`
	Email         string `json:"email"`
	Status        string `json:"status"`
	CreatedAt     string `json:"created_at"`
	Action        string `json:"action"`
	ActionLabel   string `json:"action_label"`
	ConfirmAction bool   `json:"confirm_action"`
}

type userInviteRow struct {
	ID        int64
	Username  string
	Role      string
	Status    string
	UseCount  int
	MaxUses   string
	ExpiresAt string
}

func (s *Server) userLifecycleStore() (store.UserLifecycleStore, bool) {
	lifecycle, ok := s.Store.(store.UserLifecycleStore)
	return lifecycle, ok
}

func (s *Server) userInviteStore() (store.UserInviteStore, bool) {
	invites, ok := s.Store.(store.UserInviteStore)
	return invites, ok
}

func userAdminMessage(r *http.Request, key string) string {
	return serverAdminCatalog(r).T("user_admin.errors."+key, nil)
}

var errPublicOriginRequired = errors.New("PUBLIC_ORIGIN_REQUIRED")

func (s *Server) handleAdminUsersPage(w http.ResponseWriter, r *http.Request) {
	base := strings.TrimRight(r.URL.Path, "/")
	labels, catalog := userAdminLabels(r)
	if rawID := chi.URLParam(r, "id"); rawID != "" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, userAdminMessage(r, "method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		user, err := s.Store.GetUser(r.Context(), rawID)
		if err != nil {
			http.Error(w, userAdminMessage(r, "load_failed"), http.StatusInternalServerError)
			return
		}
		if user == nil {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		status := labels["Active"]
		if user.Disabled {
			status = labels["Disabled"]
		}
		if !user.Approved {
			status = labels["PendingApproval"]
		}
		action, actionLabel := "disable", labels["Suspend"]
		if user.Disabled {
			action, actionLabel = "enable", labels["Unsuspend"]
		}
		lastLogin := labels["Never"]
		if user.LastLogin != nil {
			lastLogin = formatRequestTime(r, *user.LastLogin)
		}
		activityStore, ok := s.Store.(store.UserActivityStore)
		if !ok {
			http.Error(w, userAdminMessage(r, "load_failed"), http.StatusServiceUnavailable)
			return
		}
		loginActivity, err := activityStore.GetRecentUserLoginActivity(r.Context(), model.UserIDString(user.ID), 20)
		if err != nil {
			http.Error(w, userAdminMessage(r, "load_failed"), http.StatusInternalServerError)
			return
		}
		today := time.Now().UTC()
		today = time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC)
		startDay := today.AddDate(0, 0, -29)
		startDate := startDay.Format("2006-01-02")
		apiActivity, err := activityStore.GetUserAPIDailyActivity(r.Context(), model.UserIDString(user.ID), startDate)
		if err != nil {
			http.Error(w, userAdminMessage(r, "load_failed"), http.StatusInternalServerError)
			return
		}
		csrf := s.issuePreferenceCSRF(w, r)
		roleOptions := s.userRoleOptions(labels)
		for i := range roleOptions {
			roleOptions[i].Selected = roleOptions[i].Value == user.Role
		}
		data := map[string]any{"Loading": serverAdminCatalog(r).T("common.loading", nil), "ID": rawID, "Path": base[:strings.LastIndex(base, "/")], "CSRF": csrf, "Username": user.Username, "Email": maskUserEmail(user.Email), "Status": status, "Role": user.Role, "RoleLabel": labels["RoleLabel"], "Roles": roleOptions, "RoleSave": labels["RoleSave"], "TOTP": labels["No"], "LastLogin": lastLogin, "Action": action, "ActionLabel": actionLabel, "ConfirmAction": action == "disable", "Confirm": labels["Confirm"], "Cancel": labels["Cancel"]}
		if user.TOTPEnabled {
			data["TOTP"] = labels["Yes"]
		}
		for key, value := range labels {
			data[key] = value
		}
		content := executeTemplate(userAdminDetailTemplate, data)
		loginRows := make([]map[string]string, 0, len(loginActivity))
		for _, activity := range loginActivity {
			resultLabel := labels["ActivityFailure"]
			if activity.Result == "success" {
				resultLabel = labels["ActivitySuccess"]
			}
			loginRows = append(loginRows, map[string]string{"At": formatRequestTime(r, activity.OccurredAt), "Result": resultLabel})
		}
		apiCounts := make(map[string]int64, len(apiActivity))
		for _, activity := range apiActivity {
			apiCounts[activity.Date] = activity.RequestCount
		}
		apiRows := make([]map[string]any, 0, 30)
		hasAPIActivity := false
		for day := 0; day < 30; day++ {
			date := formatRequestDate(r, startDay.AddDate(0, 0, day))
			count := apiCounts[date]
			if count > 0 {
				hasAPIActivity = true
			}
			apiRows = append(apiRows, map[string]any{"Date": date, "Count": count})
		}
		activityData := map[string]any{
			"RoleLabel": labels["RoleLabel"], "Role": user.Role,
			"LoginActivityLabel": labels["LoginActivity"], "ActivityTimeLabel": labels["ActivityTime"],
			"ActivityResultLabel": labels["ActivityResult"], "ActivitySuccess": labels["ActivitySuccess"],
			"ActivityFailure": labels["ActivityFailure"], "NoLoginActivityLabel": labels["NoLoginActivity"],
			"APIActivityLabel": labels["APIActivity"], "ActivityDateLabel": labels["ActivityDate"],
			"RequestCountLabel": labels["RequestCount"], "NoAPIActivityLabel": labels["NoAPIActivity"],
			"Logins": loginRows, "APIRequests": apiRows, "HasAPIActivity": hasAPIActivity,
		}
		content += executeTemplate(userAdminActivityTemplate, activityData)
		title := labels["DetailsTitle"]
		s.AdminHandler.RenderContentPage(w, r, title, catalog.T("user_admin.user_details_description", nil), content)
		return
	}
	message, activationLink := "", ""
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, userAdminMessage(r, "security"), http.StatusForbidden)
			return
		}
		username, emailAddress := strings.TrimSpace(r.FormValue("username")), strings.TrimSpace(r.FormValue("email"))
		if err := validateAdminUserInput(username, emailAddress); err != nil {
			http.Error(w, userAdminMessage(r, "operation_failed"), http.StatusBadRequest)
			return
		}
		link, err := s.createAdminUser(r, username, emailAddress, r.FormValue("delivery") == "direct")
		if err != nil {
			if errors.Is(err, errPublicOriginRequired) {
				writeLocalizedHTTPError(w, r, http.StatusServiceUnavailable)
				return
			}
			http.Error(w, userAdminMessage(r, "create_failed"), http.StatusConflict)
			return
		}
		if link != "" {
			activationLink = link
		} else {
			message = labels["SentEmail"]
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, userAdminMessage(r, "method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	lifecycle, ok := s.userLifecycleStore()
	if !ok {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
		return
	}
	page, err := parsePage(r.URL.Query().Get("page"))
	if err != nil {
		http.Error(w, userAdminMessage(r, "invalid_request"), http.StatusBadRequest)
		return
	}
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	users, total, err := lifecycle.ListUsers(r.Context(), 25, (page-1)*25, search)
	if err != nil {
		http.Error(w, userAdminMessage(r, "load_failed"), http.StatusInternalServerError)
		return
	}
	rows := make([]userAdminRow, 0, len(users))
	for _, user := range users {
		status, action, label := labels["Active"], "disable", labels["Suspend"]
		if user.Disabled {
			status, action, label = labels["Disabled"], "enable", labels["Unsuspend"]
		}
		if !user.Approved {
			status = labels["PendingApproval"]
		}
		rows = append(rows, userAdminRow{ID: user.ID, Username: user.Username, Email: maskUserEmail(user.Email), Status: status, CreatedAt: formatRequestTime(r, user.CreatedAt), Action: action, ActionLabel: label, ConfirmAction: action == "disable"})
	}
	csrf := s.issuePreferenceCSRF(w, r)
	previous, next := "", ""
	if page > 1 {
		previous = pageURL(base, page-1, search)
	}
	if page*25 < total {
		next = pageURL(base, page+1, search)
	}
	data := map[string]any{"Loading": serverAdminCatalog(r).T("common.loading", nil), "Path": base, "InvitesURL": base + "/invites", "Search": search, "CSRF": csrf, "Users": rows, "Message": message, "Link": activationLink, "Previous": previous, "Next": next}
	for key, value := range labels {
		data[key] = value
	}
	content := executeTemplate(userAdminTemplate, data)
	title := labels["Title"]
	s.AdminHandler.RenderContentPage(w, r, title, catalog.T("user_admin.count", map[string]string{"count": strconv.Itoa(total)}), content)
}

func (s *Server) createAdminUser(r *http.Request, username, emailAddress string, emailLink bool) (string, error) {
	if s.BuildPublicURL("/") == "" {
		return "", errPublicOriginRequired
	}
	lifecycle, ok := s.userLifecycleStore()
	if !ok {
		return "", fmt.Errorf("user lifecycle storage unavailable")
	}
	if user, err := s.Store.GetUserByUsername(r.Context(), username); err != nil {
		return "", err
	} else if user != nil {
		return "", fmt.Errorf("username already exists")
	}
	if user, err := s.Store.GetUserByEmail(r.Context(), emailAddress); err != nil {
		return "", err
	} else if user != nil {
		return "", fmt.Errorf("email already exists")
	}
	placeholderPassword, err := randomOpaqueValue()
	if err != nil {
		return "", err
	}
	placeholder, err := auth.HashPassword(placeholderPassword)
	if err != nil {
		return "", err
	}
	user := &model.User{Username: username, Email: emailAddress, PasswordHash: placeholder, Role: s.defaultUserRole(), Source: "local", Approved: false, Disabled: true, EmailVerified: true, Visibility: "public", Language: "en", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := s.Store.CreateUser(r.Context(), user); err != nil {
		return "", err
	}
	secret, err := randomOpaqueValue()
	if err != nil {
		_ = s.Store.DeleteUser(r.Context(), model.UserIDString(user.ID))
		return "", err
	}
	digest := sha256.Sum256([]byte(secret))
	expiresIn := s.userInviteExpiration()
	if err := lifecycle.CreateUserActivationToken(r.Context(), model.UserIDString(user.ID), hex.EncodeToString(digest[:]), time.Now().Add(expiresIn)); err != nil {
		_ = s.Store.DeleteUser(r.Context(), model.UserIDString(user.ID))
		return "", err
	}
	path := "/server/auth/activate/" + url.PathEscape(secret)
	activationLink := s.BuildPublicURL(path)
	if activationLink == "" {
		_ = s.Store.DeleteUser(r.Context(), model.UserIDString(user.ID))
		return "", errPublicOriginRequired
	}
	if !emailLink || s.EmailService == nil || !s.EmailService.Available() {
		return activationLink, nil
	}
	labels, catalog := userAdminLabels(r)
	_ = labels
	body := catalog.T("user_admin.activation_email_body", map[string]string{"activation_url": activationLink})
	if err := s.EmailService.SendMessage(emailAddress, "", catalog.T("user_admin.activation_email_subject", nil), body); err != nil {
		return activationLink, nil
	}
	return "", nil
}

func (s *Server) renderActivation(w http.ResponseWriter, r *http.Request, token, message string, status int) {
	labels, _ := userAdminLabels(r)
	csrf := s.issuePreferenceCSRF(w, r)
	action := "/server/auth/invite/user/" + url.PathEscape(token)
	if strings.Contains(r.URL.Path, "/server/auth/activate/") {
		action = "/server/auth/activate/" + url.PathEscape(token)
	}
	data := map[string]string{"Loading": serverAdminCatalog(r).T("common.loading", nil), "Action": prefixPagePath(requestPathPrefix(r), action), "CSRF": csrf, "Message": message}
	for key, value := range labels {
		data[key] = value
	}
	content := executeTemplate(userActivationTemplate, data)
	title := labels["ActivateTitle"]
	page := publicPageTemplateData{Title: title, Lead: labels["ActivateLead"], NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "account-activation", Title: title, Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	_ = renderPublicPage(w, r, page)
}

func (s *Server) handleAdminUsersAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/sessions/revoke") {
		userID := chi.URLParam(r, "id")
		revoker, ok := s.Store.(store.UserSessionRevoker)
		if userID == "" || !ok {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": userAdminMessage(r, "unavailable")})
			return
		}
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
			return
		}
		if user == nil {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		count, err := revoker.RevokeAllUserSessions(r.Context(), userID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": userAdminMessage(r, "update_failed")})
			return
		}
		s.auditUserAdminActionDetails("user.sessions_revoked", userID, map[string]any{"revoked": count, "changed_by": adminActor(r)})
		writeUserJSON(w, http.StatusOK, map[string]any{"revoked": count})
		return
	}
	if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/role") {
		userID := chi.URLParam(r, "id")
		var request struct {
			Role string `json:"role"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if userID == "" || decoder.Decode(&request) != nil || !s.validUserRole(request.Role) {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
			return
		}
		if user == nil {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		oldRole := user.Role
		user.Role = request.Role
		user.UpdatedAt = time.Now().UTC()
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": userAdminMessage(r, "update_failed")})
			return
		}
		s.auditUserAdminActionDetails("user.role_changed", userID, map[string]any{"old_role": oldRole, "new_role": user.Role, "changed_by": adminActor(r)})
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": userID, "role": user.Role}})
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/password-reset") {
		userID := chi.URLParam(r, "id")
		var request struct {
			Reason string `json:"reason"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if userID == "" || decoder.Decode(&request) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		request.Reason = strings.TrimSpace(request.Reason)
		if len([]rune(request.Reason)) < 10 || len([]rune(request.Reason)) > 500 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REASON", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "LOAD_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
			return
		}
		if user == nil {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": localizedHTTPMessage(r, http.StatusNotFound),})
			return
		}
		if !user.EmailVerified {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "EMAIL_NOT_VERIFIED", "message": localizedHTTPMessage(r, http.StatusConflict),})
			return
		}
		if err := s.sendAdminPasswordReset(r, user); err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "DELIVERY_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
			return
		}
		s.auditUserAdminActionDetails("user.password_reset_sent", userID, map[string]any{"actor": adminActor(r), "reason": request.Reason})
		if err := s.createUserStateNotice(r.Context(), userID, "notifications.password_reset_required", "notifications.password_reset_required_message", "/server/auth/password/forgot"); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Println("user password reset notice failed")
		}
		writeUserJSON(w, http.StatusAccepted, map[string]any{"sent": true})
		return
	}
	lifecycle, ok := s.userLifecycleStore()
	if !ok {
		writeUserJSON(w, 503, map[string]any{"ok": false, "error": userAdminMessage(r, "unavailable")})
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/users") {
		var request struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Delivery string `json:"delivery"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request); err != nil {
			writeUserJSON(w, 400, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		request.Username = strings.TrimSpace(request.Username)
		request.Email = strings.TrimSpace(request.Email)
		if err := validateAdminUserInput(request.Username, request.Email); err != nil {
			writeUserJSON(w, 400, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		link, err := s.createAdminUser(r, request.Username, request.Email, request.Delivery == "direct")
		if err != nil {
			if errors.Is(err, errPublicOriginRequired) {
				writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "PUBLIC_ORIGIN_REQUIRED", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
				return
			}
			writeUserJSON(w, 409, map[string]any{"ok": false, "error": userAdminMessage(r, "create_failed")})
			return
		}
		writeUserJSON(w, 201, map[string]any{"ok": true, "data": map[string]any{"username": request.Username, "activation_url": link, "sent_by_email": link == ""}})
		return
	}
	if r.Method == http.MethodGet {
		if rawID := chi.URLParam(r, "id"); rawID != "" {
			user, err := s.Store.GetUser(r.Context(), rawID)
			if err != nil {
				writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
				return
			}
			if user == nil {
				writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
				return
			}
			status := "active"
			if user.Disabled {
				status = "disabled"
			}
			if !user.Approved {
				status = "pending approval"
			}
			writeUserJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"id": user.ID, "username": user.Username, "email": maskUserEmail(user.Email), "status": status, "two_factor_enabled": user.TOTPEnabled, "last_login": user.LastLogin}})
			return
		}
		page, err := parsePage(r.URL.Query().Get("page"))
		if err != nil {
			writeUserJSON(w, 400, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		search := strings.TrimSpace(r.URL.Query().Get("q"))
		users, total, err := lifecycle.ListUsers(r.Context(), 25, (page-1)*25, search)
		if err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
			return
		}
		rows := make([]map[string]any, 0, len(users))
		for _, u := range users {
			rows = append(rows, map[string]any{"id": u.ID, "username": u.Username, "display_name": u.DisplayName, "disabled": u.Disabled, "approved": u.Approved, "created_at": u.CreatedAt})
		}
		writeUserJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"users": rows, "total": total, "page": page, "per_page": 25}})
		return
	}
	if r.Method == http.MethodDelete {
		var id any = chi.URLParam(r, "id")
		if id == "" {
			writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		user, err := s.Store.GetUser(r.Context(), model.UserIDString(id))
		if err != nil || user == nil {
			writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		if err := s.Store.DeleteUser(r.Context(), model.UserIDString(id)); err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "delete_failed")})
			return
		}
		s.auditUserAdminAction("user.deleted", user.ID)
		writeUserJSON(w, 200, map[string]any{"ok": true})
		return
	}
	if r.Method == http.MethodPatch && chi.URLParam(r, "id") != "" {
		var id any = chi.URLParam(r, "id")
		var patch struct {
			DisplayName *string `json:"display_name"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&patch); err != nil || patch.DisplayName == nil || len([]rune(strings.TrimSpace(*patch.DisplayName))) > 100 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		user, err := s.Store.GetUser(r.Context(), model.UserIDString(id))
		if err != nil || user == nil {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		user.DisplayName = strings.TrimSpace(*patch.DisplayName)
		user.UpdatedAt = time.Now().UTC()
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": userAdminMessage(r, "update_failed")})
			return
		}
		s.auditUserAdminAction("user.profile_updated", user.ID)
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": user.ID, "display_name": user.DisplayName}})
		return
	}
	if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/disable") || strings.HasSuffix(r.URL.Path, "/enable")) {
		var id any = chi.URLParam(r, "id")
		if id == "" {
			var request struct {
				ID any `json:"id"`
			}
			if decodeErr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); decodeErr != nil {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
				return
			}
			id = request.ID
		}
		if id == nil || model.UserIDString(id) == "" || model.UserIDString(id) == "0" {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		user, err := s.Store.GetUser(r.Context(), model.UserIDString(id))
		if err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
			return
		}
		if user == nil {
			writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		wasDisabled := user.Disabled
		user.Disabled = strings.HasSuffix(r.URL.Path, "/disable")
		user.UpdatedAt = time.Now().UTC()
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "update_failed")})
			return
		}
		if user.Disabled && !wasDisabled {
			if err := s.createUserStateNotice(r.Context(), model.UserIDString(user.ID), "notifications.account_suspended", "notifications.account_suspended_message", "/server/contact"); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Println("user suspension notice failed")
			}
		}
		if user.Disabled {
			if err := s.revokeUserCredentials(r.Context(), user.ID); err != nil {
				writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "update_failed")})
				return
			}
		}
		event := "user.enabled"
		if user.Disabled {
			event = "user.suspended"
		}
		s.auditUserAdminAction(event, user.ID)
		status := "active"
		if user.Disabled {
			status = "disabled"
		} else if !user.EmailVerified && s.Config != nil && s.Config.Server.Users.Registration.RequireEmailVerification && s.EmailService != nil && s.EmailService.Available() {
			status = "pending_verification"
		}
		if strings.Contains(r.URL.Path, "/moderation/users/") {
			writeUserJSON(w, http.StatusOK, map[string]any{"id": user.ID, "status": status})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": user.ID, "disabled": user.Disabled}})
		return
	}
	writeUserJSON(w, 405, map[string]any{"ok": false, "error": userAdminMessage(r, "method_not_allowed")})
}

func (s *Server) handleAdminUserAction(w http.ResponseWriter, r *http.Request) {
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, userAdminMessage(r, "security"), http.StatusForbidden)
		return
	}
	rawID := chi.URLParam(r, "id")
	userID := rawID
	action := chi.URLParam(r, "action")
	if action == "" {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sessions/revoke"):
			action = "sessions"
		case strings.HasSuffix(r.URL.Path, "/role"):
			action = "role"
		}
	}
	if rawID == "" {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	redirectToDetail := func() {
		base := strings.TrimRight(r.URL.Path, "/")
		switch action {
		case "sessions":
			base = strings.TrimSuffix(base, "/sessions/revoke")
		case "role":
			base = strings.TrimSuffix(base, "/role")
		case "password-reset":
			base = strings.TrimSuffix(base, "/password-reset")
		default:
			base = base[:strings.LastIndex(base, "/")]
			if strings.Contains(base, "/moderation/users/") {
				base = base[:strings.LastIndex(base, "/")]
			}
		}
		http.Redirect(w, r, base, http.StatusSeeOther)
	}
	switch action {
	case "disable", "enable":
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil || user == nil {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		wasDisabled := user.Disabled
		user.Disabled = action == "disable"
		user.UpdatedAt = time.Now().UTC()
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			http.Error(w, userAdminMessage(r, "update_failed"), http.StatusInternalServerError)
			return
		}
		if user.Disabled && !wasDisabled {
			if err := s.createUserStateNotice(r.Context(), model.UserIDString(user.ID), "notifications.account_suspended", "notifications.account_suspended_message", "/server/contact"); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Println("user suspension notice failed")
			}
		}
		if user.Disabled {
			if err := s.revokeUserCredentials(r.Context(), user.ID); err != nil {
				http.Error(w, userAdminMessage(r, "update_failed"), http.StatusInternalServerError)
				return
			}
		}
		event := "user.enabled"
		if user.Disabled {
			event = "user.suspended"
		}
		s.auditUserAdminAction(event, user.ID)
	case "delete":
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil || user == nil {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		if r.FormValue("confirm") != user.Username {
			http.Error(w, userAdminMessage(r, "confirmation"), http.StatusBadRequest)
			return
		}
		if err := s.Store.DeleteUser(r.Context(), userID); err != nil {
			http.Error(w, userAdminMessage(r, "delete_failed"), http.StatusInternalServerError)
			return
		}
		s.auditUserAdminAction("user.deleted", user.ID)
	case "sessions":
		if len(r.Form) != 1 || len(r.Form["csrf_token"]) != 1 {
			http.Error(w, userAdminMessage(r, "invalid_request"), http.StatusBadRequest)
			return
		}
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil || user == nil {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		revoker, ok := s.Store.(store.UserSessionRevoker)
		if !ok {
			http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
			return
		}
		count, err := revoker.RevokeAllUserSessions(r.Context(), userID)
		if err != nil {
			http.Error(w, userAdminMessage(r, "update_failed"), http.StatusInternalServerError)
			return
		}
		s.auditUserAdminActionDetails("user.sessions_revoked", userID, map[string]any{"revoked": count, "changed_by": adminActor(r)})
	case "password-reset":
		if len(r.Form) != 2 || len(r.Form["csrf_token"]) != 1 || len(r.Form["reason"]) != 1 {
			http.Error(w, userAdminMessage(r, "invalid_request"), http.StatusBadRequest)
			return
		}
		reason := strings.TrimSpace(r.Form.Get("reason"))
		if len([]rune(reason)) < 10 || len([]rune(reason)) > 500 {
			http.Error(w, userAdminMessage(r, "invalid_request"), http.StatusBadRequest)
			return
		}
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil || user == nil {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		if !user.EmailVerified {
			s.renderPrivatePageError(w, r, http.StatusConflict)
			return
		}
		if err := s.sendAdminPasswordReset(r, user); err != nil {
			http.Error(w, userAdminMessage(r, "update_failed"), http.StatusServiceUnavailable)
			return
		}
		s.auditUserAdminActionDetails("user.password_reset_sent", userID, map[string]any{"actor": adminActor(r), "reason": reason})
		if err := s.createUserStateNotice(r.Context(), userID, "notifications.password_reset_required", "notifications.password_reset_required_message", "/server/auth/password/forgot"); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Println("user password reset notice failed")
		}
	case "role":
		if len(r.Form) != 2 || len(r.Form["csrf_token"]) != 1 || len(r.Form["role"]) != 1 {
			http.Error(w, userAdminMessage(r, "invalid_request"), http.StatusBadRequest)
			return
		}
		role := r.Form.Get("role")
		if !s.validUserRole(role) {
			http.Error(w, userAdminMessage(r, "invalid_request"), http.StatusBadRequest)
			return
		}
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil || user == nil {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		oldRole := user.Role
		user.Role = role
		user.UpdatedAt = time.Now().UTC()
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			http.Error(w, userAdminMessage(r, "update_failed"), http.StatusInternalServerError)
			return
		}
		s.auditUserAdminActionDetails("user.role_changed", userID, map[string]any{"old_role": oldRole, "new_role": user.Role, "changed_by": adminActor(r)})
	default:
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	if action == "role" || action == "sessions" || action == "password-reset" {
		redirectToDetail()
		return
	}
	base := strings.TrimRight(r.URL.Path, "/")
	if strings.Contains(base, "/moderation/users/") {
		base = base[:strings.Index(base, "/moderation/users/")+len("/moderation/users")]
	} else {
		base = base[:strings.Index(base, "/users/")+len("/users")]
	}
	http.Redirect(w, r, base, http.StatusSeeOther)
}

func (s *Server) sendAdminPasswordReset(r *http.Request, user *model.User) error {
	if user == nil || !user.EmailVerified || s.EmailService == nil || !s.EmailService.Available() {
		return fmt.Errorf("password reset email is unavailable")
	}
	secret, err := randomOpaqueValue()
	if err != nil {
		return err
	}
	tokenHash := sha256.Sum256([]byte(secret))
	storeID := model.UserIDString(user.ID)
	ttl := s.userPasswordResetTTL()
	if err := s.Store.CreatePasswordResetToken(r.Context(), storeID, hex.EncodeToString(tokenHash[:]), time.Now().UTC().Add(ttl)); err != nil {
		return err
	}
	resetURL := BuildURL(r, "/server/auth/password/reset/"+url.PathEscape(secret))
	templateValue, err := s.loadAdminEmailTemplate("password_reset_admin")
	if err != nil {
		return err
	}
	values := s.emailSampleData(user.Email)
	values["recipient_username"] = user.Username
	values["reset_link"] = resetURL
	values["expires"] = passwordResetExpiryLabel(ttl)
	return s.EmailService.SendMessage(user.Email, "", renderAdminEmailText(templateValue.Subject, values), renderAdminEmailText(templateValue.Body, values))
}

func (s *Server) userPasswordResetTTL() time.Duration {
	if s == nil {
		return time.Hour
	}
	s.configMu.RLock()
	var configured string
	if s.Config != nil {
		configured = s.Config.Server.Users.PasswordResetTTL
	}
	s.configMu.RUnlock()
	return parseUserPasswordResetTTL(configured)
}

func parseUserPasswordResetTTL(configured string) time.Duration {
	if strings.TrimSpace(configured) == "" {
		return time.Hour
	}
	ttl, err := time.ParseDuration(strings.TrimSpace(configured))
	if err != nil || ttl <= 0 {
		return time.Hour
	}
	return ttl
}

func passwordResetExpiryLabel(ttl time.Duration) string {
	if ttl > 0 && ttl%time.Hour == 0 {
		hours := int(ttl / time.Hour)
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}
	if ttl > 0 && ttl%time.Minute == 0 {
		minutes := int(ttl / time.Minute)
		if minutes == 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", minutes)
	}
	return ttl.String()
}

func (s *Server) createUserStateNotice(ctx context.Context, userID, title, message, link string) error {
	notifications, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		return fmt.Errorf("notification storage is unavailable")
	}
	identifier, err := randomOpaqueValue()
	if err != nil {
		return err
	}
	notification := &model.Notification{ID: identifier, UserID: userID, Type: "security", Title: title, Message: message, Link: link, CreatedAt: time.Now().UTC()}
	if err := notifications.CreateUserNotification(ctx, notification); err != nil {
		return err
	}
	s.publishUserNotification(notification)
	return nil
}

func adminActor(r *http.Request) string {
	if id, ok := admin.AdminIDFromContext(r.Context()); ok {
		return "admin:" + strconv.Itoa(id)
	}
	if identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && identity.Admin {
		return identity.Owner
	}
	return "admin"
}

func (s *Server) auditUserAdminActionDetails(event, userID string, details map[string]any) {
	if s.Logger == nil || s.Logger.Audit == nil {
		return
	}
	entry := map[string]any{"event": event, "user_id": userID, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)}
	for key, value := range details {
		entry[key] = value
	}
	encoded, err := json.Marshal(entry)
	if err == nil {
		s.Logger.Audit.Printf("%s\n", encoded)
	}
}

func (s *Server) auditUserAdminAction(event string, userID any) {
	if s.Logger == nil || s.Logger.Audit == nil {
		return
	}
	entry, err := json.Marshal(map[string]any{"event": event, "user_id": userID, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return
	}
	s.Logger.Audit.Printf("%s\n", entry)
}

func (s *Server) revokeUserCredentials(ctx context.Context, userID any) error {
	id := model.UserIDString(userID)
	tokens, err := s.Store.GetUserAPITokens(ctx, id)
	if err != nil {
		return err
	}
	for _, token := range tokens {
		if err := s.Store.DeleteAPIToken(ctx, token.ID); err != nil {
			return err
		}
	}
	return s.Store.DeleteUserSessions(ctx, id)
}

func validateAdminUserInput(username, emailAddress string) error {
	if len(username) < 2 || len(username) > 39 || strings.Trim(username, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" || strings.HasPrefix(username, "-") || strings.HasSuffix(username, "-") {
		return fmt.Errorf("invalid username")
	}
	address, err := mail.ParseAddress(emailAddress)
	if err != nil || address.Address != emailAddress {
		return fmt.Errorf("invalid email")
	}
	return nil
}

func maskUserEmail(address string) string {
	parts := strings.SplitN(address, "@", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	localRunes := []rune(parts[0])
	maskedLocal := "*"
	if len(localRunes) > 1 {
		maskedLocal = string(localRunes[0]) + strings.Repeat("*", max(1, len(localRunes)-2)) + string(localRunes[len(localRunes)-1])
	}
	domain := parts[1]
	domainParts := strings.Split(domain, ".")
	if len(domainParts) > 1 {
		labels := domainParts[:len(domainParts)-1]
		for i, label := range labels {
			if label != "" {
				first := []rune(label)[0]
				labels[i] = string(first) + "***"
			}
		}
		domain = strings.Join(append(labels, domainParts[len(domainParts)-1]), ".")
	} else if domain != "" {
		domain = string([]rune(domain)[0]) + "***"
	}
	return maskedLocal + "@" + domain
}

func userAdminLabels(r *http.Request) (map[string]string, *i18n.Catalog) {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	keys := map[string]string{
		"Title": "title", "SearchLabel": "search_label", "SearchButton": "search", "CreateTitle": "create_title",
		"UsernameLabel": "username", "EmailLabel": "email", "CreateInvite": "create_invite", "CreateDirect": "create_direct",
		"LinkLabel": "link_label", "IDLabel": "id", "StatusLabel": "status", "CreatedLabel": "created", "ActionsLabel": "actions",
		"RevokeSessions": "revoke_sessions", "Details": "details", "NoUsers": "no_users", "PageNav": "page_nav", "PreviousLabel": "previous", "NextLabel": "next",
		"DetailsTitle": "details_title", "PasswordReset": "password_reset", "PasswordResetInfo": "password_reset_info", "PasswordResetReason": "password_reset_reason", "PasswordResetPrivacy": "password_reset_privacy", "TwoFactorLabel": "two_factor", "LastLoginLabel": "last_login", "Never": "never", "DeleteUser": "delete_user",
		"LoginActivity": "login_activity", "ActivityTime": "activity_time", "ActivityResult": "activity_result",
		"ActivitySuccess": "activity_success", "ActivityFailure": "activity_failure", "NoLoginActivity": "no_login_activity",
		"APIActivity": "api_activity", "ActivityDate": "activity_date", "RequestCount": "request_count", "NoAPIActivity": "no_api_activity",
		"DeleteWarning": "delete_warning", "UsernameConfirmation": "username_confirmation", "Back": "back", "ActivateTitle": "activate_title",
		"ActivateLead": "activate_lead", "ChoosePassword": "choose_password", "ConfirmPassword": "confirm_password", "Activate": "activate",
		"PasswordMismatch": "password_mismatch", "ActivationPrompt": "activation_prompt", "SentEmail": "sent_email", "Active": "active",
		"Disabled": "disabled", "PendingApproval": "pending_approval", "Suspend": "suspend", "Unsuspend": "unsuspend", "Yes": "yes", "No": "no",
		"InviteCodes": "invite_codes", "GenerateTitle": "generate_title", "RoleLabel": "role_label", "RoleUser": "role_user", "RoleAdmin": "role_admin",
		"ExpiryLabel": "expiry_label", "ExpiryUTC": "expiry_utc", "MaxUsesLabel": "max_uses_label", "UnlimitedHint": "unlimited_hint",
		"GenerateInvite": "generate_invite", "InviteListTitle": "invite_list_title", "UsesLabel": "uses_label", "RevokeLabel": "revoke_label",
		"NoInvites": "no_invites", "Unlimited": "unlimited", "InviteTitle": "invite_title", "InviteLead": "invite_lead", "AcceptInvite": "accept_invite", "InviteFailure": "invite_failure",
	}
	labels := make(map[string]string, len(keys))
	for field, key := range keys {
		labels[field] = catalog.T("user_admin."+key, nil)
	}
	labels["Cancel"] = catalog.T("common.cancel", nil)
	labels["Confirm"] = catalog.T("common.confirm", nil)
	return labels, catalog
}

func randomOpaqueValue() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
func parsePage(raw string) (int, error) {
	if raw == "" {
		return 1, nil
	}
	page, err := strconv.Atoi(raw)
	if err != nil || page < 1 || page > 100000 {
		return 0, fmt.Errorf("invalid page")
	}
	return page, nil
}
func pageURL(path string, page int, search string) string {
	query := url.Values{"page": {strconv.Itoa(page)}}
	if search != "" {
		query.Set("q", search)
	}
	return path + "?" + query.Encode()
}

func (s *Server) handleUserInvitesPage(w http.ResponseWriter, r *http.Request) {
	labels, catalog := userAdminLabels(r)
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, userAdminMessage(r, "security"), http.StatusForbidden)
			return
		}
		username := strings.TrimSpace(r.FormValue("username"))
		if err := auth.ValidateUsername(username); err != nil {
			http.Error(w, userAdminMessage(r, "invalid_request"), http.StatusBadRequest)
			return
		}
		expiresAt, err := time.ParseInLocation("2006-01-02T15:04", r.FormValue("expires_at"), time.UTC)
		if err != nil || !expiresAt.After(time.Now()) {
			http.Error(w, userAdminMessage(r, "expiration"), http.StatusBadRequest)
			return
		}
		link, _, err := s.createUserInvite(r, username, r.FormValue("role"), expiresAt)
		if err != nil {
			http.Error(w, userAdminMessage(r, "create_failed"), http.StatusBadRequest)
			return
		}
		r.URL.RawQuery = url.Values{"created": {"1"}}.Encode()
		r = r.WithContext(context.WithValue(r.Context(), inviteLinkContextKey{}, link))
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, userAdminMessage(r, "method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	inviteStore, ok := s.userInviteStore()
	if !ok {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
		return
	}
	invites, err := inviteStore.ListUserInvites(r.Context())
	if err != nil {
		http.Error(w, userAdminMessage(r, "load_failed"), http.StatusInternalServerError)
		return
	}
	rows := make([]userInviteRow, 0, len(invites))
	for _, invite := range invites {
		rows = append(rows, userInviteRow{ID: invite.ID, Username: invite.Username, Role: invite.Role, Status: invite.Status, UseCount: invite.UseCount, MaxUses: "1", ExpiresAt: formatRequestTime(r, invite.ExpiresAt)})
	}
	csrf := s.issuePreferenceCSRF(w, r)
	defaultExpiry := s.userInviteDefaultExpiry().Format("2006-01-02T15:04")
	base := strings.TrimRight(r.URL.Path, "/")
	data := map[string]any{"Loading": serverAdminCatalog(r).T("common.loading", nil), "Path": base, "BackURL": strings.TrimSuffix(base, "/invites"), "CSRF": csrf, "Invites": rows, "ExpiryDefault": defaultExpiry, "Link": inviteLinkFromContext(r), "Roles": s.userRoleOptions(labels)}
	for key, value := range userInviteLabels(labels) {
		data[key] = value
	}
	content := executeTemplate(userInvitesTemplate, data)
	title := catalog.T("user_admin.invites_title", nil)
	s.AdminHandler.RenderContentPage(w, r, title, catalog.T("user_admin.invites_description", nil), content)
}

type inviteLinkContextKey struct{}

func inviteLinkFromContext(r *http.Request) string {
	link, _ := r.Context().Value(inviteLinkContextKey{}).(string)
	return link
}

func userInviteLabels(labels map[string]string) map[string]string {
	result := map[string]string{"GenerateTitle": labels["GenerateTitle"], "UsernameLabel": labels["UsernameLabel"], "StatusLabel": labels["StatusLabel"], "RoleLabel": labels["RoleLabel"], "RoleUser": labels["RoleUser"], "RoleAdmin": labels["RoleAdmin"], "ExpiryLabel": labels["ExpiryLabel"], "ExpiryUTC": labels["ExpiryUTC"], "MaxUsesLabel": labels["MaxUsesLabel"], "UnlimitedHint": labels["UnlimitedHint"], "GenerateInvite": labels["GenerateInvite"], "InviteListTitle": labels["InviteListTitle"], "UsesLabel": labels["UsesLabel"], "ActionsLabel": labels["ActionsLabel"], "RevokeLabel": labels["RevokeLabel"], "NoInvites": labels["NoInvites"], "Back": labels["Back"], "LinkLabel": labels["LinkLabel"], "Unlimited": labels["Unlimited"], "Cancel": labels["Cancel"], "Confirm": labels["Confirm"]}
	return result
}

func (s *Server) handleRevokeUserInvite(w http.ResponseWriter, r *http.Request) {
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, userAdminMessage(r, "security"), http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	inviteStore, ok := s.userInviteStore()
	if !ok {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
		return
	}
	revoked, err := inviteStore.RevokeUserInvite(r.Context(), id)
	if err != nil {
		http.Error(w, userAdminMessage(r, "delete_failed"), http.StatusInternalServerError)
		return
	}
	if !revoked {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	http.Redirect(w, r, r.URL.Path[:strings.LastIndex(r.URL.Path, "/")-len(strconv.FormatInt(id, 10))-1], http.StatusSeeOther)
}

func (s *Server) createUserInvite(r *http.Request, username, role string, expiresAt time.Time) (string, int64, error) {
	username = strings.TrimSpace(username)
	if strings.TrimSpace(role) == "" {
		role = s.defaultUserRole()
	}
	if err := auth.ValidateUsername(username); err != nil {
		return "", 0, fmt.Errorf("invalid username")
	}
	if !s.validUserRole(role) {
		return "", 0, fmt.Errorf("invalid role")
	}
	now := time.Now().UTC()
	if !expiresAt.After(now) || expiresAt.After(now.Add(s.userInviteExpiration())) {
		return "", 0, fmt.Errorf("invite expiry is outside the configured lifetime")
	}
	inviteStore, ok := s.userInviteStore()
	if !ok {
		return "", 0, fmt.Errorf("invite storage unavailable")
	}
	var createdBy int64
	if adminID, ok := admin.AdminIDFromContext(r.Context()); ok {
		createdBy = int64(adminID)
	} else if identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && identity.Admin {
		if identity.ID != "operator" {
			id, err := strconv.ParseInt(strings.TrimPrefix(identity.ID, "admin-"), 10, 64)
			if err != nil || id < 1 {
				return "", 0, fmt.Errorf("invalid admin identity")
			}
			createdBy = id
		}
	}
	raw, err := randomOpaqueValue()
	if err != nil {
		return "", 0, err
	}
	hash := sha256.Sum256([]byte(raw))
	invite := &model.UserInvite{Kind: "user", CodeHash: hex.EncodeToString(hash[:]), Username: username, Role: role, MaxUses: 1, Status: "active", ExpiresAt: expiresAt.UTC(), CreatedBy: createdBy, CreatedAt: time.Now().UTC()}
	if err := inviteStore.CreateUserInvite(r.Context(), invite); err != nil {
		return "", 0, err
	}
	return BuildURL(r, "/server/auth/invite/user/"+url.PathEscape(raw)), invite.ID, nil
}

func (s *Server) userInviteDefaultExpiry() time.Time {
	return time.Now().UTC().Add(s.userInviteExpiration())
}

func (s *Server) userInviteExpiration() time.Duration {
	value := "7d"
	if s.Config != nil && strings.TrimSpace(s.Config.Server.Users.Registration.InviteExpiration) != "" {
		value = strings.TrimSpace(s.Config.Server.Users.Registration.InviteExpiration)
	}
	switch value {
	case "1h":
		return time.Hour
	case "6h":
		return 6 * time.Hour
	case "24h":
		return 24 * time.Hour
	case "48h":
		return 48 * time.Hour
	default:
		return 7 * 24 * time.Hour
	}
}

func (s *Server) defaultUserRole() string {
	if s.Config != nil {
		s.configMu.RLock()
		role := strings.TrimSpace(s.Config.Server.Users.Roles.Default)
		s.configMu.RUnlock()
		if role != "" && s.validUserRole(role) {
			return role
		}
	}
	return "user"
}

func (s *Server) validUserRole(role string) bool {
	if s.Config != nil {
		s.configMu.RLock()
		defer s.configMu.RUnlock()
		for _, available := range s.Config.Server.Users.Roles.Available {
			if role == available && role != "" {
				return true
			}
		}
		return false
	}
	return role == "user"
}

type userRoleOption struct {
	Value, Label string
	Selected     bool
}

func (s *Server) userRoleOptions(labels map[string]string) []userRoleOption {
	roles := []string{"user"}
	if s.Config != nil {
		s.configMu.RLock()
		if len(s.Config.Server.Users.Roles.Available) > 0 {
			roles = append([]string(nil), s.Config.Server.Users.Roles.Available...)
		}
		s.configMu.RUnlock()
	}
	defaultRole := s.defaultUserRole()
	options := make([]userRoleOption, 0, len(roles))
	for _, role := range roles {
		label := role
		switch role {
		case "user":
			label = labels["RoleUser"]
		case "admin":
			label = labels["RoleAdmin"]
		}
		options = append(options, userRoleOption{Value: role, Label: label, Selected: role == defaultRole})
	}
	return options
}

func (s *Server) handleUserInvitesAPI(w http.ResponseWriter, r *http.Request) {
	inviteStore, ok := s.userInviteStore()
	if !ok {
		writeUserJSON(w, 503, map[string]any{"ok": false, "error": userAdminMessage(r, "unavailable")})
		return
	}
	rawID := chi.URLParam(r, "id")
	switch r.Method {
	case http.MethodGet:
		if rawID != "" {
			id, err := strconv.ParseInt(rawID, 10, 64)
			if err != nil || id < 1 {
				writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
				return
			}
			invite, err := inviteStore.GetUserInvite(r.Context(), id)
			if err != nil {
				writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
				return
			}
			if invite == nil {
				writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
				return
			}
			writeUserJSON(w, 200, map[string]any{"ok": true, "data": invite})
			return
		}
		invites, err := inviteStore.ListUserInvites(r.Context())
		if err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
			return
		}
		writeUserJSON(w, 200, map[string]any{"ok": true, "data": invites})
	case http.MethodPost:
		var request struct {
			Username  string     `json:"username"`
			Role      string     `json:"role"`
			ExpiresAt *time.Time `json:"expires_at"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || requireJSONEnd(decoder) != nil {
			writeUserJSON(w, 400, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		request.Username = strings.TrimSpace(request.Username)
		if auth.ValidateUsername(request.Username) != nil || request.ExpiresAt != nil && (!request.ExpiresAt.After(time.Now()) || request.ExpiresAt.After(time.Now().Add(s.userInviteExpiration()))) || request.Role != "" && !s.validUserRole(request.Role) {
			writeUserJSON(w, 400, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
			return
		}
		expiresAt := s.userInviteDefaultExpiry()
		if request.ExpiresAt != nil {
			expiresAt = request.ExpiresAt.UTC()
		}
		link, inviteID, err := s.createUserInvite(r, request.Username, request.Role, expiresAt)
		if err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "create_failed")})
			return
		}
		rawCode := strings.TrimPrefix(link, BuildURL(r, "/server/auth/invite/user/"))
		writeUserJSON(w, 201, map[string]any{"ok": true, "data": map[string]any{"id": inviteID, "url": link, "code": rawCode, "username": request.Username, "expires_at": expiresAt, "max_uses": 1}})
	case http.MethodDelete:
		id, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil || id < 1 {
			writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		revoked, err := inviteStore.RevokeUserInvite(r.Context(), id)
		if err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "delete_failed")})
			return
		}
		if !revoked {
			writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		writeUserJSON(w, 200, map[string]any{"ok": true})
	default:
		writeUserJSON(w, 405, map[string]any{"ok": false, "error": userAdminMessage(r, "method_not_allowed")})
	}
}

func (s *Server) handleUserInviteAcceptance(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "token")
	if len(code) < 32 || len(code) > 256 {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	inviteStore, ok := s.userInviteStore()
	if !ok {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet {
		invite, err := inviteStore.GetUserInviteByCode(r.Context(), code, time.Now())
		if err != nil {
			http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
			return
		}
		if invite == nil {
			if strings.Contains(r.URL.Path, "/server/auth/activate/") {
				lifecycle, available := s.userLifecycleStore()
				hash := sha256.Sum256([]byte(code))
				valid, validationErr := false, error(nil)
				if available {
					valid, validationErr = lifecycle.ValidateUserActivationToken(r.Context(), hex.EncodeToString(hash[:]), time.Now().UTC())
				}
				if !available || validationErr != nil {
					http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
					return
				}
				if !valid {
					s.renderPrivatePageError(w, r, http.StatusNotFound)
					return
				}
			} else {
				s.renderPrivatePageError(w, r, http.StatusNotFound)
				return
			}
			labels, _ := userAdminLabels(r)
			s.renderActivation(w, r, code, labels["ActivationPrompt"], http.StatusOK)
			return
		}
		s.renderUserInviteAcceptance(w, r, code, invite.Username, http.StatusOK, "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, userAdminMessage(r, "method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, userAdminMessage(r, "security"), http.StatusForbidden)
		return
	}
	invite, err := inviteStore.GetUserInviteByCode(r.Context(), code, time.Now())
	if err != nil {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
		return
	}
	if invite == nil {
		if !strings.Contains(r.URL.Path, "/server/auth/activate/") {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		password, confirm := r.FormValue("password"), r.FormValue("confirm_password")
		labels, _ := userAdminLabels(r)
		if s.validateUserPassword(password) != nil || password != confirm {
			s.renderActivation(w, r, code, labels["PasswordMismatch"], http.StatusBadRequest)
			return
		}
		completed, ok := s.Store.(interface {
			CompleteUserActivationToken(context.Context, string, time.Time, string) (bool, error)
		})
		if !ok {
			http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
			return
		}
		hash := sha256.Sum256([]byte(code))
		passwordHash, err := auth.HashPassword(password)
		if err != nil {
			http.Error(w, userAdminMessage(r, "activation_failed"), http.StatusInternalServerError)
			return
		}
		activated, err := completed.CompleteUserActivationToken(r.Context(), hex.EncodeToString(hash[:]), time.Now(), passwordHash)
		if err != nil {
			http.Error(w, userAdminMessage(r, "activation_failed"), http.StatusInternalServerError)
			return
		}
		if !activated {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		http.Redirect(w, r, "/server/auth/login?registered=1", http.StatusSeeOther)
		return
	}
	user, err := s.completeUserInvite(r, code, invite.Username, r.FormValue("email"), r.FormValue("password"), r.FormValue("confirm_password"))
	if user != nil {
		if err != nil {
			http.Redirect(w, r, "/server/auth/verify/resend?delivery=failed", http.StatusSeeOther)
		} else {
			http.Redirect(w, r, "/server/auth/login?registered=1", http.StatusSeeOther)
		}
		return
	}
	labels, _ := userAdminLabels(r)
	s.renderUserInviteAcceptance(w, r, code, invite.Username, http.StatusBadRequest, labels["InviteFailure"])
}

func (s *Server) handleUserActivationAPI(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "token")
	invalid := func() {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "INVALID_ACTIVATION", "message": localizedHTTPMessage(r, http.StatusNotFound),})
	}
	if len(code) != 64 {
		invalid()
		return
	}
	lifecycle, ok := s.userLifecycleStore()
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	hash := sha256.Sum256([]byte(code))
	tokenHash := hex.EncodeToString(hash[:])
	if r.Method == http.MethodGet {
		valid, err := lifecycle.ValidateUserActivationToken(r.Context(), tokenHash, time.Now().UTC())
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if !valid {
			invalid()
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"valid": true}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	var request struct {
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || s.validateUserPassword(request.Password) != nil {
		invalid()
		return
	}
	passwordHash, err := auth.HashPassword(request.Password)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	activated, err := lifecycle.CompleteUserActivationToken(r.Context(), tokenHash, time.Now().UTC(), passwordHash)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if !activated {
		invalid()
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"activated": true}})
}

func (s *Server) renderUserInviteAcceptance(w http.ResponseWriter, r *http.Request, code, username string, status int, message string) {
	labels, catalog := userAdminLabels(r)
	csrf := s.issuePreferenceCSRF(w, r)
	data := map[string]string{"Loading": catalog.T("common.loading", nil), "Action": "/server/auth/invite/user/" + url.PathEscape(code), "CSRF": csrf, "InviteLead": catalog.T("user_admin.invite_lead", nil), "Username": username, "Error": message}
	for key, value := range labels {
		data[key] = value
	}
	content := executeTemplate(userInviteAcceptanceTemplate, data)
	title := catalog.T("user_admin.invite_title", nil)
	page := publicPageTemplateData{Title: title, Lead: title, NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "user-invite", Title: title, Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	_ = renderPublicPage(w, r, page)
}

func (s *Server) handleVerificationResend(w http.ResponseWriter, r *http.Request) {
	labels, catalog := userAdminLabels(r)
	message := ""
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, userAdminMessage(r, "security"), http.StatusForbidden)
			return
		}
		var deliveryErr error
		emailAddress := strings.TrimSpace(r.FormValue("email"))
		if auth.ValidateEmail(emailAddress) == nil && s.EmailService != nil && s.EmailService.Available() {
			user, lookupErr := s.Store.GetUserByEmail(r.Context(), emailAddress)
			if lookupErr != nil {
				deliveryErr = lookupErr
			}
			if user != nil && !user.EmailVerified && deliveryErr == nil {
				if tokens, ok := s.Store.(store.EmailVerificationStore); ok {
					token, err := randomOpaqueValue()
					if err != nil {
						deliveryErr = err
					} else {
						digest := sha256.Sum256([]byte(token))
						if err := tokens.CreateEmailVerification(r.Context(), model.UserIDString(user.ID), hex.EncodeToString(digest[:]), time.Now().Add(48*time.Hour)); err != nil {
							deliveryErr = err
						} else {
							verifyURL := BuildURL(r, "/server/auth/verify/"+url.PathEscape(token))
							body := catalog.T("email.verify_body", map[string]string{"verify_url": verifyURL})
							deliveryErr = s.EmailService.SendMessage(emailAddress, "", catalog.T("email.verify_subject", nil), body)
						}
					}
				} else {
					deliveryErr = fmt.Errorf("email verification store unavailable")
				}
			}
		}
		if deliveryErr != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("verification email resend failed: %v", deliveryErr)
		}
		message = catalog.T("user_admin.resend_message", nil)
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, userAdminMessage(r, "method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(verificationResendTemplate, map[string]string{"Loading": catalog.T("common.loading", nil), "Lead": catalog.T("user_admin.resend_lead", nil), "Message": message, "CSRF": csrf, "EmailLabel": labels["EmailLabel"], "Button": catalog.T("user_admin.resend_button", nil)})
	title := catalog.T("user_admin.resend_title", nil)
	page := publicPageTemplateData{Title: title, Lead: title, NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "verification-resend", Title: title, Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	_ = renderPublicPage(w, r, page)
}

func (s *Server) completeUserInvite(r *http.Request, code, username, emailAddress, password, confirm string) (*model.User, error) {
	username = strings.TrimSpace(username)
	emailAddress = strings.TrimSpace(emailAddress)
	if err := auth.ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := auth.ValidateEmail(emailAddress); err != nil {
		return nil, err
	}
	if err := s.validateUserPassword(password); err != nil {
		return nil, err
	}
	if password != confirm {
		return nil, fmt.Errorf("password mismatch")
	}
	if existing, err := s.Store.GetUserByUsername(r.Context(), username); err != nil {
		return nil, err
	} else if existing != nil {
		return nil, fmt.Errorf("username unavailable")
	}
	if existing, err := s.Store.GetUserByEmail(r.Context(), emailAddress); err != nil {
		return nil, err
	} else if existing != nil {
		return nil, fmt.Errorf("email unavailable")
	}
	inviteStore, ok := s.userInviteStore()
	if !ok {
		return nil, fmt.Errorf("invites unavailable")
	}
	invite, err := inviteStore.GetUserInviteByCode(r.Context(), code, time.Now())
	if err != nil || invite == nil {
		return nil, fmt.Errorf("invite invalid")
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	requiresVerification := s.Config != nil && s.Config.Server.Users.Registration.RequireEmailVerification && s.EmailService != nil && s.EmailService.Available()
	user := &model.User{Username: username, Email: emailAddress, PasswordHash: hash, MustChangePassword: true, Role: invite.Role, Source: "local", EmailVerified: !requiresVerification, Visibility: "public", Language: "en", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := inviteStore.CompleteUserInvite(r.Context(), code, time.Now(), user); err != nil {
		return nil, err
	}
	if requiresVerification {
		tokens, ok := s.Store.(store.EmailVerificationStore)
		if !ok {
			return user, fmt.Errorf("email verification unavailable")
		}
		token, tokenErr := randomOpaqueValue()
		if tokenErr != nil {
			return user, tokenErr
		}
		digest := sha256.Sum256([]byte(token))
		if tokenErr = tokens.CreateEmailVerification(r.Context(), model.UserIDString(user.ID), hex.EncodeToString(digest[:]), time.Now().Add(48*time.Hour)); tokenErr != nil {
			return user, tokenErr
		}
		lang, _ := requestLanguage(r)
		catalog, _ := i18n.Resolve(lang)
		verifyURL := BuildURL(r, "/server/auth/verify/"+url.PathEscape(token))
		body := catalog.T("email.verify_body", map[string]string{"verify_url": verifyURL})
		if tokenErr = s.EmailService.SendMessage(emailAddress, "", catalog.T("email.verify_subject", nil), body); tokenErr != nil {
			return user, tokenErr
		}
	}
	return user, nil
}

func (s *Server) handleUserInviteAPI(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "token")
	if len(code) < 32 || len(code) > 256 {
		writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
		return
	}
	inviteStore, ok := s.userInviteStore()
	if !ok {
		writeUserJSON(w, 503, map[string]any{"ok": false, "error": userAdminMessage(r, "unavailable")})
		return
	}
	if r.Method == http.MethodGet {
		invite, err := inviteStore.GetUserInviteByCode(r.Context(), code, time.Now())
		if err != nil {
			writeUserJSON(w, 500, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
			return
		}
		if invite == nil {
			writeUserJSON(w, 404, map[string]any{"ok": false, "error": userAdminMessage(r, "not_found")})
			return
		}
		writeUserJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"valid": true, "username": invite.Username, "expires_at": invite.ExpiresAt}})
		return
	}
	if r.Method != http.MethodPost {
		writeUserJSON(w, 405, map[string]any{"ok": false, "error": userAdminMessage(r, "method_not_allowed")})
		return
	}
	var request struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || requireJSONEnd(decoder) != nil {
		writeUserJSON(w, 400, map[string]any{"ok": false, "error": userAdminMessage(r, "invalid_request")})
		return
	}
	invite, err := inviteStore.GetUserInviteByCode(r.Context(), code, time.Now().UTC())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": userAdminMessage(r, "load_failed")})
		return
	}
	if invite == nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "INVALID_INVITE", "message": localizedHTTPMessage(r, http.StatusNotFound),})
		return
	}
	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	user, err := s.completeUserInvite(r, code, invite.Username, request.Email, request.Password, request.Password)
	if user == nil && err != nil {
		writeUserJSON(w, 400, map[string]any{"ok": false, "error": userAdminMessage(r, "operation_failed")})
		return
	}
	status := "active"
	if !user.EmailVerified {
		status = "pending_verification"
	}
	writeUserJSON(w, 201, map[string]any{"ok": true, "data": map[string]any{"id": user.ID, "username": user.Username, "email": maskUserEmail(user.Email), "status": status}})
}

func remainingInviteUses(invite *model.UserInvite) any {
	if invite.MaxUses == 0 {
		return "unlimited"
	}
	remaining := invite.MaxUses - invite.UseCount
	if remaining < 0 {
		remaining = 0
	}
	return remaining
}
