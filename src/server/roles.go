package server

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

var roleNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
var rolePermissions = []string{"read", "write", "delete", "moderate"}
var errRoleChangeRejected = errors.New("role change rejected")
var errRoleInvalid = errors.New("invalid role input")
var errRoleDuplicate = errors.New("role name already exists")
var errRoleProtected = errors.New("built-in or default role is immutable")
var errRoleNotFound = errors.New("role does not exist")

var rolesTemplate = template.Must(template.New("roles").Parse(`<section class="section-card" aria-labelledby="role-create-heading"><h2 id="role-create-heading">{{.CreateTitle}}</h2><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="role-name">{{.NameLabel}}</label><input class="input" id="role-name" name="name" minlength="2" maxlength="32" pattern="[a-z][a-z0-9_-]*" required><fieldset><legend>{{.PermissionsLabel}}</legend>{{range .Permissions}}<label><input type="checkbox" name="permissions" value="{{.Value}}">{{.Label}}</label>{{end}}</fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.CreateButton}}</button></form></section>{{if .Roles}}<section class="section-card" aria-labelledby="role-list-heading"><h2 id="role-list-heading">{{.RolesLabel}}</h2><div class="table-wrapper" role="region" aria-label="{{.RolesLabel}}" tabindex="0"><table class="data-table"><caption>{{.RolesLabel}}</caption><thead><tr><th scope="col">{{.NameLabel}}</th><th scope="col">{{.PermissionsLabel}}</th><th scope="col">{{.ActionsLabel}}</th></tr></thead><tbody>{{range .Roles}}<tr><td><a class="table-action-link" href="{{$.Path}}/{{.ID}}">{{.Name}}</a></td><td>{{.PermissionsText}}</td><td><a class="table-action-link" href="{{$.Path}}/{{.ID}}">{{$.EditButton}}</a></td></tr>{{end}}</tbody></table></div></section>{{else}}<p class="empty-state">{{.Empty}}</p>{{end}}`))

var roleDetailTemplate = template.Must(template.New("role-detail").Parse(`<section class="section-card stack" aria-labelledby="role-detail-heading"><h2 id="role-detail-heading">{{.Name}}</h2>{{if .CanEdit}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><fieldset><legend>{{.PermissionsLabel}}</legend>{{range .Options}}<label><input type="checkbox" name="permissions" value="{{.Value}}" {{if .Selected}}checked{{end}}>{{.Label}}</label>{{end}}</fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.SaveButton}}</button></form>{{else}}<p>{{.PermissionsText}}</p><p>{{.ProtectedLabel}}</p>{{end}}{{if .CanDelete}}<form class="stack" method="post" action="{{.Path}}/delete"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="role-confirm">{{.ConfirmLabel}}</label><input class="input" id="role-confirm" name="confirm" required autocomplete="off"><label for="replacement-role">{{.ReplacementLabel}}</label><select class="input" id="replacement-role" name="replacement_role_id" required>{{range .ReplacementRoles}}<option value="{{.ID}}">{{.Name}}</option>{{end}}</select><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.DeleteButton}}</button></form>{{end}}<p><a href="{{.ListPath}}">{{.Back}}</a></p></section>`))

type roleRow struct {
	ID              int64
	Name            string
	Options         []rolePermissionRow
	CanDelete       bool
	CanEdit         bool
	PermissionsText string
}

type roleReplacementRow struct {
	ID   int64
	Name string
}

type rolePermissionOption struct {
	Value string
	Label string
}

type rolePermissionRow struct {
	Value    string
	Label    string
	Selected bool
}

func (s *Server) handleRolesPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, serverAdminText(r, "admin.legacy.errors.role_security"), http.StatusForbidden)
			return
		}
		name := chi.URLParam(r, "id")
		var err error
		if name == "" {
			name = r.FormValue("name")
			err = s.createRole(name, r.Form["permissions"])
		} else {
			_, roleName, found := s.resolveUserRoleID(r.Context(), name)
			if !found {
				err = errRoleChangeRejected
			} else {
				err = s.updateRole(roleName, r.Form["permissions"])
			}
		}
		if err != nil {
			http.Error(w, serverAdminText(r, "user_admin.role_create_failed"), http.StatusConflict)
			return
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
		return
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		http.Error(w, serverAdminText(r, "user_admin.roles_unavailable"), http.StatusInternalServerError)
		return
	}
	s.configMu.RLock()
	roles := make([]roleRow, 0, len(s.Config.Server.Users.Roles.Available))
	permissionSet := make(map[string]struct{}, len(rolePermissions))
	for _, permission := range rolePermissions {
		permissionSet[permission] = struct{}{}
	}
	for roleName, configured := range s.Config.Server.Users.Roles.Permissions {
		if isBuiltInUserRole(roleName) {
			continue
		}
		for _, permission := range configured {
			permissionSet[permission] = struct{}{}
		}
	}
	availablePermissions := make([]string, 0, len(permissionSet))
	for permission := range permissionSet {
		availablePermissions = append(availablePermissions, permission)
	}
	sort.Strings(availablePermissions)
	for _, name := range s.Config.Server.Users.Roles.Available {
		permissions, _ := s.roleByNameLocked(name)
		permissions = append([]string(nil), permissions...)
		sort.Strings(permissions)
		if name == "admin" {
			permissions = []string{catalog.T("user_admin.role_all_permissions", nil)}
		}
		permissions = filterRolePermissions(permissions)
		sort.Strings(permissions)
		options := make([]rolePermissionRow, 0, len(availablePermissions))
		for _, permission := range availablePermissions {
			selected := false
			for _, current := range permissions {
				if current == permission {
					selected = true
					break
				}
			}
			label := permission
			if permission == "read" || permission == "write" || permission == "delete" || permission == "moderate" {
				label = catalog.T("user_admin.role_permission_"+permission, nil)
			}
			options = append(options, rolePermissionRow{Value: permission, Label: label, Selected: selected})
		}
		roleID, roleErr := s.userRoleIDByName(r.Context(), name)
		if roleErr != nil {
			s.configMu.RUnlock()
			http.Error(w, serverAdminText(r, "user_admin.roles_unavailable"), http.StatusInternalServerError)
			return
		}
		roles = append(roles, roleRow{ID: roleID, Name: name, Options: options, CanEdit: !isBuiltInUserRole(name), PermissionsText: strings.Join(permissions, ", "), CanDelete: !isBuiltInUserRole(name) && name != s.Config.Server.Users.Roles.Default})
	}
	s.configMu.RUnlock()
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })
	options := make([]rolePermissionOption, 0, len(availablePermissions))
	for _, permission := range availablePermissions {
		label := catalog.T("user_admin.role_permission_"+permission, nil)
		if label == "user_admin.role_permission_"+permission {
			label = permission
		}
		options = append(options, rolePermissionOption{Value: permission, Label: label})
	}
	base := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/users/roles")
	csrf := s.issuePreferenceCSRF(w, r)
	title := catalog.T("user_admin.roles_title", nil)
	if id := chi.URLParam(r, "id"); id != "" {
		roleID, roleName, found := s.resolveUserRoleID(r.Context(), id)
		if !found {
			http.NotFound(w, r)
			return
		}
		for _, role := range roles {
			if role.ID != roleID || role.Name != roleName {
				continue
			}
			replacements := make([]roleReplacementRow, 0, len(roles))
			for _, candidate := range roles {
				if candidate.Name != role.Name {
					replacements = append(replacements, roleReplacementRow{ID: candidate.ID, Name: candidate.Name})
				}
			}
			content := executeTemplate(roleDetailTemplate, map[string]any{
				"Loading": catalog.T("common.loading", nil),
				"Name":    role.Name, "Options": role.Options, "CanEdit": role.CanEdit, "CanDelete": role.CanDelete,
				"PermissionsText": role.PermissionsText, "PermissionsLabel": catalog.T("user_admin.role_permissions", nil),
				"SaveButton": catalog.T("user_admin.role_save", nil), "ProtectedLabel": catalog.T("user_admin.role_protected", nil),
				"ConfirmLabel": catalog.T("user_admin.role_name", nil), "ReplacementLabel": catalog.T("user_admin.role_list", nil),
				"ReplacementRoles": replacements, "DeleteButton": catalog.T("user_admin.role_delete", nil),
				"Back": catalog.T("common.back", nil), "Path": base + "/" + strconv.FormatInt(role.ID, 10), "ListPath": base, "CSRF": csrf,
			})
			s.AdminHandler.RenderContentPage(w, r, title+": "+role.Name, catalog.T("user_admin.roles_description", nil), content)
			return
		}
		http.NotFound(w, r)
		return
	}
	content := executeTemplate(rolesTemplate, map[string]any{"Loading": catalog.T("common.loading", nil), "Path": base, "CSRF": csrf, "Roles": roles, "RolesLabel": catalog.T("user_admin.role_list", nil), "Permissions": options, "CreateTitle": catalog.T("user_admin.role_create_title", nil), "CreateButton": catalog.T("user_admin.role_create", nil), "SaveButton": catalog.T("user_admin.role_save", nil), "NameLabel": catalog.T("user_admin.role_name", nil), "PermissionsLabel": catalog.T("user_admin.role_permissions", nil), "ActionsLabel": catalog.T("user_admin.actions", nil), "DeleteButton": catalog.T("user_admin.role_delete", nil), "ProtectedLabel": catalog.T("user_admin.role_protected", nil), "Empty": catalog.T("user_admin.role_empty", nil), "Cancel": catalog.T("common.cancel", nil), "Confirm": catalog.T("common.confirm", nil), "EditButton": catalog.T("common.edit", nil)})
	s.AdminHandler.RenderContentPage(w, r, title, catalog.T("user_admin.roles_description", nil), content)
}

func (s *Server) handleDeleteRolePage(w http.ResponseWriter, r *http.Request) {
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, serverAdminText(r, "admin.legacy.errors.role_security"), http.StatusForbidden)
		return
	}
	_, name, found := s.resolveUserRoleID(r.Context(), chi.URLParam(r, "id"))
	if !found || r.FormValue("confirm") != name {
		http.Error(w, serverAdminText(r, "user_admin.errors.confirmation"), http.StatusBadRequest)
		return
	}
	_, replacement, replacementFound := s.resolveUserRoleID(r.Context(), r.FormValue("replacement_role_id"))
	if !replacementFound {
		http.Error(w, serverAdminText(r, "user_admin.role_delete_failed"), http.StatusBadRequest)
		return
	}
	if err := s.deleteRoleAndReassign(r.Context(), name, replacement); err != nil {
		http.Error(w, serverAdminText(r, "user_admin.role_delete_failed"), http.StatusConflict)
		return
	}
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/users/roles"), http.StatusSeeOther)
}

func (s *Server) handleRolesAPI(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		defer s.configMu.RUnlock()
		if id != "" {
			roleID, parseErr := strconv.ParseInt(id, 10, 64)
			name, found := s.userRoleNameByID(r.Context(), roleID)
			permissions, ok := s.roleByNameLocked(name)
			if parseErr != nil || !found || !ok {
				writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": serverAdminText(r, "user_admin.role_not_found")})
				return
			}
			writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": roleID, "name": name, "permissions": permissions}})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.rolesLocked()})
	case http.MethodPost:
		var request struct {
			Name        string   `json:"name"`
			Permissions []string `json:"permissions"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": serverAdminText(r, "admin.legacy.errors.invalid_request")})
			return
		}
		if err := s.createRole(request.Name, request.Permissions); err != nil {
			writeUserJSON(w, roleMutationStatus(err), map[string]any{"ok": false, "error": serverAdminText(r, "user_admin.role_create_failed")})
			return
		}
		roleID, _ := s.userRoleIDByName(r.Context(), request.Name)
		writeUserJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": roleID, "name": request.Name, "permissions": uniqueSorted(request.Permissions)}})
	case http.MethodPatch:
		var request struct {
			Permissions []string `json:"permissions"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": serverAdminText(r, "admin.legacy.errors.invalid_request")})
			return
		}
		roleID, parseErr := strconv.ParseInt(id, 10, 64)
		name, found := s.userRoleNameByID(r.Context(), roleID)
		if parseErr != nil || !found {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": serverAdminText(r, "user_admin.role_update_failed")})
			return
		}
		if err := s.updateRole(name, request.Permissions); err != nil {
			writeUserJSON(w, roleMutationStatus(err), map[string]any{"ok": false, "error": serverAdminText(r, "user_admin.role_update_failed")})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": roleID, "name": name, "permissions": uniqueSorted(request.Permissions)}})
	case http.MethodDelete:
		var request struct {
			ReplacementRoleID string `json:"replacement_role_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request); err != nil || request.ReplacementRoleID == "" {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		roleID, parseErr := strconv.ParseInt(id, 10, 64)
		name, found := s.userRoleNameByID(r.Context(), roleID)
		replacementID, replacementErr := strconv.ParseInt(request.ReplacementRoleID, 10, 64)
		replacement, replacementFound := s.userRoleNameByID(r.Context(), replacementID)
		if parseErr != nil || !found || replacementErr != nil || !replacementFound || replacementID == roleID {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": serverAdminText(r, "user_admin.role_delete_failed")})
			return
		}
		if err := s.deleteRoleAndReassign(r.Context(), name, replacement); err != nil {
			writeUserJSON(w, roleMutationStatus(err), map[string]any{"ok": false, "error": serverAdminText(r, "user_admin.role_delete_failed")})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		w.Header().Set("Allow", "GET, POST, PATCH, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func roleMutationStatus(err error) int {
	switch {
	case errors.Is(err, errRoleProtected):
		return http.StatusForbidden
	case errors.Is(err, errRoleInvalid), errors.Is(err, errRoleNotFound):
		return http.StatusUnprocessableEntity
	case errors.Is(err, errRoleDuplicate):
		return http.StatusConflict
	default:
		return http.StatusConflict
	}
}

func (s *Server) createRole(name string, permissions []string) error {
	if !roleNamePattern.MatchString(name) || !validRolePermissions(permissions) {
		return errRoleInvalid
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if _, exists := s.roleByNameLocked(name); exists {
		return errRoleDuplicate
	}
	roles, ok := s.Store.(store.UserRoleStore)
	if !ok {
		return errRoleChangeRejected
	}
	role := &model.ServerRole{Name: name, Permissions: uniqueSorted(permissions)}
	if err := roles.CreateUserRole(context.Background(), role); err != nil {
		return errors.Join(errRoleDuplicate, err)
	}
	s.Config.Server.Users.Roles.Available = append(s.Config.Server.Users.Roles.Available, name)
	if s.Config.Server.Users.Roles.Permissions == nil {
		s.Config.Server.Users.Roles.Permissions = make(map[string][]string)
	}
	s.Config.Server.Users.Roles.Permissions[name] = append([]string(nil), role.Permissions...)
	return nil
}

func (s *Server) updateRole(name string, permissions []string) error {
	if !roleNamePattern.MatchString(name) || !validRolePermissions(permissions) {
		return errRoleInvalid
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if _, exists := s.roleByNameLocked(name); !exists {
		return errRoleNotFound
	}
	if isBuiltInUserRole(name) {
		return errRoleProtected
	}
	roles, ok := s.Store.(store.UserRoleStore)
	if !ok {
		return errRoleNotFound
	}
	roleID, err := s.userRoleIDByName(context.Background(), name)
	if err != nil {
		return err
	}
	if err := roles.UpdateUserRole(context.Background(), &model.ServerRole{ID: roleID, Name: name, Permissions: uniqueSorted(permissions)}); err != nil {
		return err
	}
	s.Config.Server.Users.Roles.Permissions[name] = uniqueSorted(permissions)
	return nil
}

func (s *Server) deleteRole(ctx context.Context, name string) error {
	return s.deleteRoleAndReassign(ctx, name, "")
}

func (s *Server) deleteRoleAndReassign(ctx context.Context, name, replacement string) error {
	if !roleNamePattern.MatchString(name) {
		return errRoleInvalid
	}
	if isBuiltInUserRole(name) {
		return errRoleProtected
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if name == s.Config.Server.Users.Roles.Default {
		return errRoleProtected
	}
	if _, exists := s.roleByNameLocked(name); !exists {
		return errRoleInvalid
	}
	if replacement == "" || replacement == name {
		return errRoleInvalid
	}
	if _, exists := s.roleByNameLocked(replacement); !exists {
		return errRoleInvalid
	}
	roleStore, ok := s.Store.(store.UserRoleStore)
	if !ok {
		return errRoleChangeRejected
	}
	roleID, err := s.userRoleIDByName(ctx, name)
	if err != nil {
		return err
	}
	replacementID, err := s.userRoleIDByName(ctx, replacement)
	if err != nil {
		return err
	}
	if err := roleStore.DeleteUserRoleAndReassign(ctx, roleID, replacementID); err != nil {
		return err
	}
	available := s.Config.Server.Users.Roles.Available[:0]
	for _, role := range s.Config.Server.Users.Roles.Available {
		if role != name {
			available = append(available, role)
		}
	}
	s.Config.Server.Users.Roles.Available = available
	delete(s.Config.Server.Users.Roles.Permissions, name)
	return nil
}

func (s *Server) userRoleIDByName(ctx context.Context, name string) (int64, error) {
	roles, ok := s.Store.(store.UserRoleStore)
	if !ok {
		return 0, errRoleChangeRejected
	}
	items, err := roles.ListUserRoles(ctx)
	if err != nil {
		return 0, err
	}
	for _, role := range items {
		if role.Name == name {
			return role.ID, nil
		}
	}
	return 0, errRoleNotFound
}

func (s *Server) userRoleNameByID(ctx context.Context, id int64) (string, bool) {
	roles, ok := s.Store.(store.UserRoleStore)
	if !ok {
		return "", false
	}
	items, err := roles.ListUserRoles(ctx)
	if err != nil {
		return "", false
	}
	for _, role := range items {
		if role.ID == id {
			return role.Name, true
		}
	}
	return "", false
}

func (s *Server) resolveUserRoleID(ctx context.Context, identifier string) (int64, string, bool) {
	if id, err := strconv.ParseInt(identifier, 10, 64); err == nil {
		name, ok := s.userRoleNameByID(ctx, id)
		return id, name, ok
	}
	id, err := s.userRoleIDByName(ctx, identifier)
	return id, identifier, err == nil
}

func (s *Server) rolesLocked() []map[string]any {
	roles := make([]map[string]any, 0, len(s.Config.Server.Users.Roles.Available))
	for _, name := range s.Config.Server.Users.Roles.Available {
		permissions, _ := s.roleByNameLocked(name)
		permissions = append([]string(nil), permissions...)
		sort.Strings(permissions)
		id, err := s.userRoleIDByName(context.Background(), name)
		if err != nil {
			switch name {
			case "admin":
				id = 1
			case "moderator":
				id = 2
			case "user":
				id = 3
			}
		}
		roles = append(roles, map[string]any{"id": id, "name": name, "permissions": permissions, "builtin": isBuiltInUserRole(name)})
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i]["name"].(string) < roles[j]["name"].(string) })
	return roles
}

func (s *Server) roleByNameLocked(name string) ([]string, bool) {
	for _, available := range s.Config.Server.Users.Roles.Available {
		if available == name {
			switch name {
			case "admin":
				return []string{"read", "write", "delete", "moderate"}, true
			case "moderator":
				return []string{"read", "write", "moderate"}, true
			case "user":
				return []string{"read"}, true
			}
			return append([]string(nil), s.Config.Server.Users.Roles.Permissions[name]...), true
		}
	}
	return nil, false
}

func validRolePermissions(permissions []string) bool {
	if len(permissions) == 0 {
		return false
	}
	allowed := make(map[string]struct{}, len(rolePermissions))
	for _, permission := range rolePermissions {
		allowed[permission] = struct{}{}
	}
	for _, permission := range permissions {
		if _, ok := allowed[permission]; !ok {
			return false
		}
	}
	return true
}

func isBuiltInUserRole(name string) bool {
	return name == "admin" || name == "moderator" || name == "user"
}

func filterRolePermissions(permissions []string) []string {
	allowed := make(map[string]struct{}, len(rolePermissions))
	for _, permission := range rolePermissions {
		allowed[permission] = struct{}{}
	}
	filtered := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		if _, ok := allowed[permission]; ok {
			filtered = append(filtered, permission)
		}
	}
	return filtered
}

func uniqueSorted(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; !ok {
			seen[value] = struct{}{}
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
