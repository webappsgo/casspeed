package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-ldap/ldap/v3"
)

func TestLDAPUserFilterEscapesLoginValue(t *testing.T) {
	username := `*)(|(uid=*))`
	filter, err := ldapUserFilter("(uid={username})", username)
	if err != nil {
		t.Fatalf("ldapUserFilter() error = %v", err)
	}
	want := "(uid=" + ldap.EscapeFilter(username) + ")"
	if filter != want || strings.Contains(filter, "(|") {
		t.Fatalf("ldapUserFilter() = %q, want safely escaped %q", filter, want)
	}
}

func TestLDAPUserFilterRequiresUsernamePlaceholder(t *testing.T) {
	if _, err := ldapUserFilter("(objectClass=person)", "alice"); err == nil {
		t.Fatal("ldapUserFilter() accepted a filter without a username placeholder")
	}
}

func TestDialLDAPEnforcesTLSModeAndVerification(t *testing.T) {
	tests := []struct {
		name   string
		server string
		mode   string
		verify bool
	}{
		{name: "starttls requires ldap scheme", server: "ldaps://127.0.0.1:636", mode: "starttls", verify: true},
		{name: "ldaps requires ldaps scheme", server: "ldap://127.0.0.1:389", mode: "ldaps", verify: true},
		{name: "plaintext is not allowed remotely", server: "ldap://8.8.8.8:389", mode: "none", verify: true},
		{name: "remote verification cannot be disabled", server: "ldaps://8.8.8.8:636", mode: "ldaps", verify: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			connection, err := dialLDAP(context.Background(), test.server, test.mode, test.verify, time.Second, time.Second)
			if connection != nil {
				_ = connection.Close()
			}
			if err == nil {
				t.Fatal("dialLDAP() unexpectedly accepted unsafe transport settings")
			}
		})
	}
}

func TestLDAPDurationsRequirePositiveValues(t *testing.T) {
	if duration, err := ldapDuration("", 3*time.Second); err != nil || duration != 3*time.Second {
		t.Fatalf("ldapDuration() default = %v, %v", duration, err)
	}
	for _, value := range []string{"invalid", "0s", "-1s"} {
		if _, err := ldapDuration(value, time.Second); err == nil {
			t.Errorf("ldapDuration(%q) unexpectedly succeeded", value)
		}
	}
}

func TestLDAPMappedAttributesAreUniqueAndSorted(t *testing.T) {
	got := ldapMappedAttributes(map[string]string{
		"username": "uid", "email": "mail", "name": "cn", "groups": "memberOf", "external_id": "uid", "empty": " ",
	})
	want := []string{"cn", "mail", "memberOf", "uid"}
	if len(got) != len(want) {
		t.Fatalf("ldapMappedAttributes() = %v, want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("ldapMappedAttributes() = %v, want %v", got, want)
		}
	}
}

func TestLDAPFailureTrackingAppliesIndependentBackoffs(t *testing.T) {
	userKey := ldapFailureKey("ldap-throttle-test", "user-"+time.Now().Format("150405.000000000"))
	serviceKey := ldapFailureKey("ldap-service-test", time.Now().Format("150405.000000000"))
	now := time.Now()
	for range 4 {
		recordLDAPUserFailure(userKey, now)
	}
	ldapAuthFailures.Lock()
	userRecord := ldapAuthFailures.users[userKey]
	ldapAuthFailures.Unlock()
	if !userRecord.blockedUntil.IsZero() {
		t.Fatalf("user backoff began before the failure limit: %+v", userRecord)
	}
	recordLDAPUserFailure(userKey, now)
	ldapAuthFailures.Lock()
	userRecord = ldapAuthFailures.users[userKey]
	ldapAuthFailures.Unlock()
	if userRecord.blockedUntil.Sub(now) != 15*time.Second {
		t.Fatalf("first user backoff = %v, want 15s", userRecord.blockedUntil.Sub(now))
	}
	if err := waitLDAPUserBackoff(context.Background(), userKey); err == nil {
		t.Fatal("user backoff did not reject an attempt during its cooldown")
	} else if _, ok := err.(*ldapBackoffError); !ok {
		t.Fatalf("user backoff error = %T, want *ldapBackoffError", err)
	}
	recordLDAPServiceFailure(serviceKey, now, 37*time.Second)
	ldapAuthFailures.Lock()
	serviceRecord := ldapAuthFailures.services[serviceKey]
	ldapAuthFailures.Unlock()
	if serviceRecord.blockedUntil.Sub(now) != 37*time.Second {
		t.Fatalf("service bind backoff = %v, want 37s", serviceRecord.blockedUntil.Sub(now))
	}
	if err := waitLDAPServiceBackoff(context.Background(), serviceKey); err == nil {
		t.Fatal("service-account backoff did not reject an attempt during its cooldown")
	} else if _, ok := err.(*ldapBackoffError); !ok {
		t.Fatalf("service-account backoff error = %T, want *ldapBackoffError", err)
	}
	clearLDAPFailure(ldapAuthFailures.users, userKey)
	clearLDAPFailure(ldapAuthFailures.services, serviceKey)
}

func TestLDAPReferralParsingAndAllowlist(t *testing.T) {
	original := ldap.NewSearchRequest("dc=example,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, "(uid=alice)", []string{"uid"}, nil)
	referralURL, request, err := parseLDAPReferral("ldap://directory.example.test:389/ou=people,dc=example,dc=test?cn,mail?sub?(uid=alice)", original)
	if err != nil {
		t.Fatalf("parseLDAPReferral() error = %v", err)
	}
	if request.BaseDN != "ou=people,dc=example,dc=test" || request.Scope != ldap.ScopeWholeSubtree || request.Filter != "(uid=alice)" || len(request.Attributes) != 2 {
		t.Fatalf("referral search request = %+v", request)
	}
	provider := config.LDAPProviderConfig{Server: "ldap://directory.example.test:389", TLSMode: "starttls"}
	if !ldapReferralAllowed(referralURL, provider) {
		t.Fatal("listed LDAP referral host was rejected")
	}
	otherURL, _, err := parseLDAPReferral("ldap://unlisted.example.test:389/dc=example,dc=test", original)
	if err != nil {
		t.Fatalf("parseLDAPReferral() unlisted URL error = %v", err)
	}
	if ldapReferralAllowed(otherURL, provider) {
		t.Fatal("unlisted LDAP referral host was allowed")
	}
}

func TestLDAPReferralRejectsUnsafeTargets(t *testing.T) {
	original := ldap.NewSearchRequest("dc=example,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, "(uid=alice)", nil, nil)
	for _, value := range []string{
		"ldap://user:password@directory.example.test/dc=example,dc=test",
		"ldap://directory.example.test/dc=example,dc=test?cn?unsupported?(uid=alice)",
		"ldap://directory.example.test/dc=example,dc=test?cn?sub?(uid=alice)?!unsupported",
	} {
		if _, _, err := parseLDAPReferral(value, original); err == nil {
			t.Errorf("parseLDAPReferral(%q) unexpectedly succeeded", value)
		}
	}
}
