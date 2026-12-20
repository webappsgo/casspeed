package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

type agentActivationFailureStore struct {
	*store.SQLiteStore
	rollbackErr error
	rolledBack  bool
}

func (s *agentActivationFailureStore) ActivateAgentCredential(context.Context, string, string) error {
	return errors.New("activation unavailable")
}

func (s *agentActivationFailureStore) RollbackManagedAgentRegistration(ctx context.Context, agentID string) error {
	s.rolledBack = true
	if s.rollbackErr != nil {
		return s.rollbackErr
	}
	return s.SQLiteStore.RollbackManagedAgentRegistration(ctx, agentID)
}

func TestAgentCollectionCreatesScopedCredential(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()

	s := minimalServer()
	s.Store = database
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/agents", strings.NewReader(`{"name":"workstation","tags":["lab"],"registration_window":"24 hours"}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(withAgentAPIIdentity(request.Context(), apiTokenIdentity{UserID: "42", Scope: "global"}))
	response := httptest.NewRecorder()
	s.handleAgentCollectionAPI(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create agent status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Data.ID == "" || result.Data.Token == "" {
		t.Fatalf("created agent response omitted its ID or one-time credential: %#v", result.Data)
	}
	agents, err := database.ListManagedAgents(context.Background(), "user", "42", time.Now().UTC())
	if err != nil || len(agents) != 1 || agents[0].ID != result.Data.ID {
		t.Fatalf("created agent inventory = %#v, %v", agents, err)
	}
}

func TestAgentPolicyReturnsEmptyInstructionList(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()

	s := minimalServer()
	s.Store = database
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/agents/policy?after_seq=0", nil)
	request = request.WithContext(withAgentAPIIdentity(request.Context(), apiTokenIdentity{UserID: "42", Owner: "user:42", Scope: "agent", AgentID: "agent-1"}))
	response := httptest.NewRecorder()
	s.handleAgentPolicyAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("policy status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool              `json:"ok"`
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data == nil || len(result.Data) != 0 {
		t.Fatalf("policy response = %#v, want an empty instruction list", result)
	}
}

func TestAgentPolicyRejectsInvalidSequence(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()

	s := minimalServer()
	s.Store = database
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/agents/policy?after_seq=-1", nil)
	request = request.WithContext(withAgentAPIIdentity(request.Context(), apiTokenIdentity{UserID: "42", Owner: "user:42", Scope: "agent", AgentID: "agent-1"}))
	response := httptest.NewRecorder()
	s.handleAgentPolicyAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid sequence status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
}

func TestAgentRegistrationRollsBackWhenCredentialActivationFails(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()
	const agentID = "agent-activation-failure"
	tokenValue := "usr_" + strings.Repeat("a", 40)
	tokenHash := sha256.Sum256([]byte(tokenValue))
	token := &model.APIToken{ID: "pending", OwnerType: "user", OwnerID: "42", Name: "agent-" + agentID, Token: hex.EncodeToString(tokenHash[:]), TokenPrefix: tokenValue[:8], TokenLast4: tokenValue[len(tokenValue)-4:], Scope: "agent", AgentID: agentID, CreatedAt: now}
	if err := database.CreateOwnedAPIToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateManagedAgent(ctx, store.ManagedAgent{ID: agentID, Name: "workstation", Scope: "user", OwnerID: "42", TokenID: token.ID, Tags: "[]", Status: "pending", IntervalSeconds: 30, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	activationFailure := &agentActivationFailureStore{SQLiteStore: database}
	s.Store = activationFailure
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agents/register", strings.NewReader(`{"hostname":"host-one","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":30}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(withAgentAPIIdentity(request.Context(), apiTokenIdentity{Owner: "user:42", UserID: "42", Scope: "agent", AgentID: agentID, TokenID: token.ID}))
	response := httptest.NewRecorder()
	s.handleAgentRegisterAPI(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("registration status = %d, want 500: %s", response.Code, response.Body.String())
	}
	if !activationFailure.rolledBack {
		t.Fatal("registration rollback was not attempted after credential activation failed")
	}
	registered, err := database.GetManagedAgent(ctx, "user", "42", agentID, now)
	if err != nil || registered == nil || registered.Status != "pending" || !registered.LastSeenAt.IsZero() {
		t.Fatalf("agent after failed activation = %#v, %v; want pending", registered, err)
	}
	if claimed, err := database.RegisterManagedAgent(ctx, *registered, token.ID, now.Add(time.Second)); err != nil || !claimed {
		t.Fatalf("registration claim after failed activation = %t, %v; want unclaimed", claimed, err)
	}
}
