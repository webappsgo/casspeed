package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
	"golang.org/x/image/bmp"
)

func TestUserAvatarGravatarAndUploadLifecycle(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "avatar-owner", Email: "avatar@example.test", Visibility: "public", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.DataDir = t.TempDir()
	call := func(method, body string, contentType string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/users/avatar", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		identity := apiTokenIdentity{UserID: model.UserIDString(user.ID), ID: "avatar-test-token", Owner: "user:" + model.UserIDString(user.ID), Scope: "read-write"}
		r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, identity))
		w := httptest.NewRecorder()
		s.handleUserAvatarAPI(w, r)
		return w
	}
	if got := call(http.MethodPatch, `{"type":"url","url":"https://images.example.test/avatar.png"}`, "application/json"); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("external avatar URL update = %d, want %d: %s", got.Code, http.StatusUnprocessableEntity, got.Body.String())
	}
	storedUser, err := database.GetUser(context.Background(), model.UserIDString(user.ID))
	if err != nil || storedUser.AvatarType != "gravatar" || storedUser.AvatarURL != "" {
		t.Fatalf("rejected external avatar URL changed profile data: %#v, %v", storedUser, err)
	}
	getResponse := call(http.MethodGet, "", "")
	var avatarResponse struct {
		Data struct {
			Type string            `json:"type"`
			URLs map[string]string `json:"urls"`
		} `json:"data"`
	}
	if getResponse.Code != http.StatusOK || json.Unmarshal(getResponse.Body.Bytes(), &avatarResponse) != nil || avatarResponse.Data.Type != "gravatar" || !strings.Contains(avatarResponse.Data.URLs["256"], "gravatar.com/avatar/") {
		t.Fatalf("default avatar response after rejected URL = %d %s", getResponse.Code, getResponse.Body.String())
	}
	if got := call(http.MethodPatch, `{"type":"gravatar"}`, "application/json"); got.Code != http.StatusOK {
		t.Fatalf("Gravatar reset = %d: %s", got.Code, got.Body.String())
	}
	storedUser, err = database.GetUser(context.Background(), model.UserIDString(user.ID))
	if err != nil || storedUser.AvatarType != "gravatar" || storedUser.AvatarURL != "" {
		t.Fatalf("Gravatar type was not persisted: %#v, %v", storedUser, err)
	}
	user.AvatarType, user.AvatarURL = storedUser.AvatarType, storedUser.AvatarURL
	getResponse = call(http.MethodGet, "", "")
	if getResponse.Code != http.StatusOK || json.Unmarshal(getResponse.Body.Bytes(), &avatarResponse) != nil || avatarResponse.Data.Type != "gravatar" || !strings.Contains(avatarResponse.Data.URLs["32"], "s=32") || !strings.Contains(avatarResponse.Data.URLs["128"], "s=128") {
		t.Fatalf("Gravatar size URLs = %d %s", getResponse.Code, getResponse.Body.String())
	}
	var imageData bytes.Buffer
	if err := png.Encode(&imageData, image.NewRGBA(image.Rect(0, 0, 64, 64))); err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "avatar.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(imageData.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/avatar", &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	identity := apiTokenIdentity{UserID: model.UserIDString(user.ID), ID: "avatar-test-token", Owner: "user:" + model.UserIDString(user.ID), Scope: "read-write"}
	r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, identity))
	w := httptest.NewRecorder()
	s.handleUserAvatarAPI(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("avatar upload = %d: %s", w.Code, w.Body.String())
	}
	storedUser, err = database.GetUser(context.Background(), model.UserIDString(user.ID))
	if err != nil || storedUser.AvatarType != "upload" {
		t.Fatalf("uploaded avatar type was not persisted: %#v, %v", storedUser, err)
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		if _, err := os.Stat(filepath.Join(s.DataDir, "uploads", "avatars", fmt.Sprintf("user_%s_%s.png", model.UserIDString(user.ID), size))); err != nil {
			t.Errorf("missing %s avatar: %v", size, err)
		}
	}
	r = httptest.NewRequest(http.MethodGet, "/uploads/avatars/user_"+model.UserIDString(user.ID)+"_64.png", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("avatar", fmt.Sprintf("user_%s_64.png", model.UserIDString(user.ID)))
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w = httptest.NewRecorder()
	s.handleAvatarFile(w, r)
	if w.Code != http.StatusOK || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("avatar serve = %d, headers=%v", w.Code, w.Header())
	}
	torRequest := httptest.NewRequest(http.MethodGet, "/uploads/avatars/user_"+model.UserIDString(user.ID)+"_64.png", nil)
	torContext := chi.NewRouteContext()
	torContext.URLParams.Add("avatar", fmt.Sprintf("user_%s_64.png", model.UserIDString(user.ID)))
	torRequest = torRequest.WithContext(context.WithValue(torRequest.Context(), chi.RouteCtxKey, torContext))
	torRequest = torRequest.WithContext(context.WithValue(torRequest.Context(), overlayRequestKey{}, "tor"))
	torResponse := httptest.NewRecorder()
	s.handleAvatarFile(torResponse, torRequest)
	if torResponse.Code != http.StatusOK || torResponse.Header().Get("Content-Type") != "image/svg+xml; charset=utf-8" || strings.Contains(torResponse.Body.String(), "avatar-owner") {
		t.Fatalf("Tor avatar response = %d, %v, %s", torResponse.Code, torResponse.Header(), torResponse.Body.String())
	}
}

func TestUserAvatarSettingsFormIsNoJavaScriptAndPersistsAvatar(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "avatar-form-owner", Email: "avatar-form@example.test", Visibility: "public", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.DataDir = t.TempDir()
	identity := &pageIdentity{User: user}
	get := httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/settings", nil)
	get = get.WithContext(context.WithValue(get.Context(), pageIdentityContextKey{}, identity))
	getResponse := httptest.NewRecorder()
	s.handleUserSettingsPage(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `enctype="multipart/form-data"`) || !strings.Contains(getResponse.Body.String(), `action="/users/settings"`) || !strings.Contains(getResponse.Body.String(), `name="form_type" value="avatar"`) || !strings.Contains(getResponse.Body.String(), `name="csrf_token"`) {
		t.Fatalf("account settings avatar form missing or unusable without JavaScript: %d %s", getResponse.Code, getResponse.Body.String())
	}
	if !strings.Contains(getResponse.Body.String(), `class="profile-menu"`) || !strings.Contains(getResponse.Body.String(), `class="avatar"`) {
		t.Fatal("signed-in page header did not render the user's avatar icon")
	}
	csrfStart := strings.Index(getResponse.Body.String(), `name="csrf_token" value="`)
	if csrfStart < 0 {
		t.Fatal("account settings page did not include a CSRF token")
	}
	csrfStart += len(`name="csrf_token" value="`)
	csrfEnd := strings.IndexByte(getResponse.Body.String()[csrfStart:], '"')
	if csrfEnd < 0 {
		t.Fatal("account settings page returned a malformed CSRF token")
	}
	csrf := getResponse.Body.String()[csrfStart : csrfStart+csrfEnd]
	csrfCookie := getResponse.Result().Cookies()
	if len(csrfCookie) == 0 {
		t.Fatal("account settings page did not set a CSRF cookie")
	}
	var imageData bytes.Buffer
	if err := png.Encode(&imageData, image.NewRGBA(image.Rect(0, 0, 64, 64))); err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("csrf_token", csrf); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("type", "upload"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("form_type", "avatar"); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("file", "avatar.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(imageData.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/settings", &body)
	post.Header.Set("Content-Type", writer.FormDataContentType())
	post.Header.Set("Origin", "http://casspeed.test")
	post.AddCookie(csrfCookie[0])
	post = post.WithContext(context.WithValue(post.Context(), pageIdentityContextKey{}, identity))
	postResponse := httptest.NewRecorder()
	s.handleUserSettingsPage(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/users/settings?avatar_updated=1" {
		t.Fatalf("avatar form submit = %d, location %q, body %s", postResponse.Code, postResponse.Header().Get("Location"), postResponse.Body.String())
	}
	stored, err := database.GetUser(context.Background(), model.UserIDString(user.ID))
	if err != nil || stored.AvatarType != "upload" || stored.AvatarURL != fmt.Sprintf("/uploads/avatars/user_%s_256.png", model.UserIDString(user.ID)) {
		t.Fatalf("avatar form did not persist upload: %#v, %v", stored, err)
	}
}

func TestDecodeAvatarAcceptsRequiredRasterFormats(t *testing.T) {
	var bmpData bytes.Buffer
	if err := bmp.Encode(&bmpData, image.NewRGBA(image.Rect(0, 0, 64, 64))); err != nil {
		t.Fatal(err)
	}
	webpData, err := os.ReadFile("testdata/blue-purple-pink.lossy.webp")
	if err != nil {
		t.Fatal(err)
	}
	var pngData bytes.Buffer
	if err := png.Encode(&pngData, image.NewRGBA(image.Rect(0, 0, 64, 64))); err != nil {
		t.Fatal(err)
	}
	icoData := make([]byte, 22+pngData.Len())
	binary.LittleEndian.PutUint16(icoData[2:4], 1)
	binary.LittleEndian.PutUint16(icoData[4:6], 1)
	icoData[6], icoData[7] = 64, 64
	binary.LittleEndian.PutUint16(icoData[10:12], 1)
	binary.LittleEndian.PutUint16(icoData[12:14], 32)
	binary.LittleEndian.PutUint32(icoData[14:18], uint32(pngData.Len()))
	binary.LittleEndian.PutUint32(icoData[18:22], 22)
	copy(icoData[22:], pngData.Bytes())
	for _, test := range []struct {
		name, format string
		data         []byte
	}{
		{name: "bmp", format: "bmp", data: bmpData.Bytes()},
		{name: "webp", format: "webp", data: webpData},
		{name: "ico", format: "ico", data: icoData},
	} {
		t.Run(test.name, func(t *testing.T) {
			decoded, format, err := decodeAvatar(test.data)
			if err != nil || format != test.format {
				t.Fatalf("decodeAvatar() = format %q, err %v", format, err)
			}
			if decoded.Bounds().Dx() < 64 || decoded.Bounds().Dy() < 64 {
				t.Fatalf("decoded avatar bounds = %v", decoded.Bounds())
			}
		})
	}
}
