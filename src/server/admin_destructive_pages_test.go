package server

import (
	"strings"
	"testing"
)

func TestAdminDestructivePagesRequireConfirmationPopovers(t *testing.T) {
	pages := map[string]string{
		"users": executeTemplate(userAdminTemplate, map[string]any{
			"Path": "/server/admin/users", "InvitesURL": "/server/admin/users/invites", "SearchLabel": "Search", "SearchButton": "Search",
			"CreateTitle": "Create", "UsernameLabel": "Username", "EmailLabel": "Email", "CreateInvite": "Invite", "CreateDirect": "Create",
			"Users": []userAdminRow{{ID: 4, Username: "reader", Status: "Active", CreatedAt: "today", Action: "disable", ActionLabel: "Suspend", ConfirmAction: true}},
			"CSRF":  "csrf", "Loading": "Loading…", "IDLabel": "ID", "StatusLabel": "Status", "CreatedLabel": "Created", "ActionsLabel": "Actions",
			"Cancel": "Cancel", "Confirm": "Confirm", "RevokeSessions": "Revoke sessions", "Details": "Details", "NoUsers": "No users",
			"PageNav": "Pages", "PreviousLabel": "Previous", "NextLabel": "Next",
		}),
		"user detail": executeTemplate(userAdminDetailTemplate, map[string]any{
			"Path": "/server/admin/users", "ID": int64(4), "CSRF": "csrf", "Username": "reader", "Email": "r***@example.test",
			"Status": "Active", "TOTP": "No", "LastLogin": "Never", "Action": "disable", "ActionLabel": "Suspend", "ConfirmAction": true,
			"UsernameLabel": "Username", "EmailLabel": "Email", "StatusLabel": "Status", "TwoFactorLabel": "Two-factor", "LastLoginLabel": "Last login",
			"Cancel": "Cancel", "Confirm": "Confirm", "Loading": "Loading…", "RevokeSessions": "Revoke sessions", "DeleteUser": "Delete user", "DeleteWarning": "This is permanent.",
			"UsernameConfirmation": "Type the username", "Back": "Back",
		}),
		"invites": executeTemplate(userInvitesTemplate, map[string]any{
			"Path": "/server/admin/users/invites", "BackURL": "/server/admin/users", "CSRF": "csrf", "Invites": []userInviteRow{{ID: 7, Username: "invited-user", Role: "user", Status: "active", UseCount: 0, MaxUses: "1", ExpiresAt: "tomorrow"}},
			"ExpiryDefault": "tomorrow", "GenerateTitle": "Generate", "RoleLabel": "Role", "Roles": []userRoleOption{}, "ExpiryLabel": "Expires",
			"ExpiryUTC": "UTC", "MaxUsesLabel": "Max uses", "UnlimitedHint": "Zero is unlimited", "GenerateInvite": "Generate invite",
			"InviteListTitle": "Invites", "UsesLabel": "Uses", "ActionsLabel": "Actions", "RevokeLabel": "Revoke", "Cancel": "Cancel",
			"Confirm": "Confirm", "Loading": "Loading…", "NoInvites": "No invites", "Back": "Back",
		}),
	}
	role := executeTemplate(roleDetailTemplate, map[string]any{
		"Name": "support", "Options": []rolePermissionRow{}, "CanEdit": true, "CanDelete": true,
		"PermissionsLabel": "Permissions", "SaveButton": "Save", "ProtectedLabel": "Protected",
		"ConfirmLabel": "Type the role name", "ReplacementLabel": "Replacement role", "ReplacementRoles": []roleReplacementRow{{ID: 3, Name: "user"}},
		"DeleteButton": "Delete role", "Back": "Back", "Path": "/server/admin/users/roles/support",
		"ListPath": "/server/admin/users/roles", "CSRF": "csrf",
	})
	if !strings.Contains(role, `name="confirm" required`) || !strings.Contains(role, `name="replacement_role_id" required`) {
		t.Fatalf("role deletion lacks typed confirmation and replacement: %s", role)
	}
	for name, page := range pages {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(page, "popover") || !strings.Contains(page, `type="button" popovertarget=`) || !strings.Contains(page, `type="submit" data-loading-text="Loading…">Confirm</button>`) {
				t.Fatalf("destructive action lacks a confirmation popover: %s", page)
			}
			if name == "users" {
				for _, value := range []string{"invite", "direct"} {
					want := `type="submit" name="delivery" value="` + value + `" data-loading-text="Loading…"`
					if !strings.Contains(page, want) {
						t.Errorf("user creation submitter %q lacks explicit submit and loading behavior: %s", value, page)
					}
				}
			}
		})
	}
}
