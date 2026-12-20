package store

import (
	"context"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestUserActivityRecordsLoginEventsAndDailyAPIRequests(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	user := &model.User{Username: "activity-user", Email: "activity@example.test", Approved: true, EmailVerified: true}
	if err := st.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	first := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	if err := st.RecordUserLoginActivity(context.Background(), userID, "success", first); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordUserLoginActivity(context.Background(), userID, "failure", first.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordUserAPIRequest(context.Background(), userID, first); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordUserAPIRequest(context.Background(), userID, first.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordUserAPIRequest(context.Background(), userID, first.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	logins, err := st.GetRecentUserLoginActivity(context.Background(), userID, 20)
	if err != nil || len(logins) != 2 || logins[0].Result != "failure" || logins[1].Result != "success" {
		t.Fatalf("login activity = %#v, err=%v", logins, err)
	}
	daily, err := st.GetUserAPIDailyActivity(context.Background(), userID, "2026-12-01")
	if err != nil || len(daily) != 2 || daily[0].Date != "2026-12-01" || daily[0].RequestCount != 2 || daily[1].Date != "2026-12-02" || daily[1].RequestCount != 1 {
		t.Fatalf("daily API activity = %#v, err=%v", daily, err)
	}
	if err := st.RecordUserLoginActivity(context.Background(), userID, "password=secret", first); err == nil {
		t.Fatal("invalid login result was accepted")
	}
}

func TestDeleteExpiredSessionsCleansUserActivityAtContractRetentions(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	user := &model.User{Username: "activity-retention", Email: "activity-retention@example.test", Approved: true, EmailVerified: true}
	if err := st.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	now := time.Now().UTC()
	if err := st.RecordUserLoginActivity(context.Background(), userID, "failure", now.AddDate(0, 0, -91)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordUserLoginActivity(context.Background(), userID, "success", now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordUserAPIRequest(context.Background(), userID, now.AddDate(-1, -2, 0)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordUserAPIRequest(context.Background(), userID, now); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteExpiredSessions(context.Background()); err != nil {
		t.Fatal(err)
	}
	logins, err := st.GetRecentUserLoginActivity(context.Background(), userID, 20)
	if err != nil || len(logins) != 1 || logins[0].Result != "success" {
		t.Fatalf("retained login activity = %#v, err=%v", logins, err)
	}
	daily, err := st.GetUserAPIDailyActivity(context.Background(), userID, now.AddDate(0, -13, 0).Format("2006-01-02"))
	if err != nil || len(daily) != 1 {
		t.Fatalf("retained daily API activity = %#v, err=%v", daily, err)
	}
}
