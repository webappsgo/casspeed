package handler

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/go-chi/chi/v5"
)

func serveShareImage(method, route, requestPath string, handler http.HandlerFunc) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.MethodFunc(method, route, handler)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(method, requestPath, nil))
	return recorder
}

func TestShareImageTextRendersArabicWithEmbeddedFonts(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 320, 80))
	if err := drawShareText(img, 8, 8, "التنزيل", image.Black, 32); err != nil {
		t.Fatalf("draw shaped Arabic text: %v", err)
	}
	painted := 0
	for index := 3; index < len(img.Pix); index += 4 {
		if img.Pix[index] != 0 {
			painted++
		}
	}
	if painted == 0 {
		t.Fatal("Arabic share label produced no visible glyphs")
	}
}

func TestShareImageLocalizedLabelsRenderAcrossShippedLocales(t *testing.T) {
	for _, locale := range []string{"ar", "de", "en", "es", "fr", "it"} {
		t.Run(locale, func(t *testing.T) {
			catalog, err := i18n.Resolve(locale)
			if err != nil {
				t.Fatalf("load %s locale: %v", locale, err)
			}
			img := image.NewRGBA(image.Rect(0, 0, 480, 80))
			if err := drawShareText(img, 8, 8, catalog.T("result_page.download", nil), image.Black, 24); err != nil {
				t.Fatalf("draw %s download label: %v", locale, err)
			}
			painted := 0
			for index := 3; index < len(img.Pix); index += 4 {
				if img.Pix[index] != 0 {
					painted++
				}
			}
			if painted == 0 {
				t.Fatalf("%s download label produced no visible glyphs", locale)
			}
		})
	}
}

func TestShareImageGetSharePNG(t *testing.T) {
	store := newMockStore()
	store.testsByCode["ABC123"] = &model.SpeedTest{
		ShareCode:    "ABC123",
		DownloadMbps: 123.4,
		UploadMbps:   56.7,
		PingMs:       12.3,
		Timestamp:    time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC),
	}
	handler := NewShareImageHandler(store)
	recorder := serveShareImage(http.MethodGet, "/share/{code}.png", "/share/ABC123.png", handler.GetSharePNG)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GetSharePNG status = %d, want 200", recorder.Code)
	}
	if recorder.Header().Get("Content-Type") != "image/png" || recorder.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Errorf("image headers = %#v", recorder.Header())
	}
	img, err := png.Decode(bytes.NewReader(recorder.Body.Bytes()))
	if err != nil {
		t.Fatalf("decode PNG response: %v", err)
	}
	if got := img.Bounds().Size(); got.X != 1200 || got.Y != 630 {
		t.Errorf("PNG dimensions = %v, want 1200x630", got)
	}
	if store.testsByCode["ABC123"].ShareViews != 1 {
		t.Errorf("share views = %d, want incremented once", store.testsByCode["ABC123"].ShareViews)
	}
}

func TestSharePNGUsesThemePaletteCookie(t *testing.T) {
	store := newMockStore()
	store.testsByCode["LIGHT1"] = &model.SpeedTest{ShareCode: "LIGHT1", DownloadMbps: 1, UploadMbps: 1, Timestamp: time.Now().UTC()}
	handler := NewShareImageHandler(store)
	router := chi.NewRouter()
	router.MethodFunc(http.MethodGet, "/share/{code}.png", handler.GetSharePNG)
	request := httptest.NewRequest(http.MethodGet, "/share/LIGHT1.png", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	img, err := png.Decode(bytes.NewReader(recorder.Body.Bytes()))
	if err != nil {
		t.Fatalf("decode light-theme PNG response: %v", err)
	}
	background := color.RGBAModel.Convert(img.At(0, 0)).(color.RGBA)
	accent := color.RGBAModel.Convert(img.At(60, 100)).(color.RGBA)
	if background != (color.RGBA{R: 255, G: 255, B: 255, A: 255}) {
		t.Errorf("light PNG background = %#v, want white", background)
	}
	if accent != (color.RGBA{R: 9, G: 105, B: 218, A: 255}) {
		t.Errorf("light PNG accent = %#v, want the shared light primary token", accent)
	}
}

func TestShareImageGetShareSVG(t *testing.T) {
	store := newMockStore()
	store.testsByCode["SVG123"] = &model.SpeedTest{
		ShareCode:    "SVG123",
		DownloadMbps: 42.5,
		UploadMbps:   10.0,
		PingMs:       8.2,
		Timestamp:    time.Date(2024, time.June, 7, 8, 9, 10, 0, time.UTC),
	}
	handler := NewShareImageHandler(store)
	recorder := serveShareImage(http.MethodGet, "/s/{code}.svg", "/s/SVG123.svg", handler.GetShareSVG)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GetShareSVG status = %d, want 200", recorder.Code)
	}
	if recorder.Header().Get("Content-Type") != "image/svg+xml" || recorder.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Errorf("image headers = %#v", recorder.Header())
	}
	for _, text := range []string{"role=\"img\" aria-labelledby=\"share-title share-description\"", "<title id=\"share-title\">Speed test result</title>", "<desc id=\"share-description\">Download 42.5 Mbps, upload 10.0 Mbps, ping 8.2 ms</desc>", ">Download<", ">42.5 Mbps<", ">Upload<", ">10.0 Mbps<", ">Ping<", ">8.2 ms<", ">Jitter<", ">Packet loss<"} {
		if !strings.Contains(recorder.Body.String(), text) {
			t.Errorf("SVG response is missing %q", text)
		}
	}
	catalog, err := i18n.Resolve("en")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/s/SVG123.svg", nil)
	wantTimestamp := handler.formattedTimestamp(request, store.testsByCode["SVG123"].Timestamp, catalog)
	if !strings.Contains(recorder.Body.String(), wantTimestamp) {
		t.Errorf("SVG response is missing locale-formatted timestamp %q", wantTimestamp)
	}
	if store.testsByCode["SVG123"].ShareViews != 1 {
		t.Errorf("share views = %d, want incremented once", store.testsByCode["SVG123"].ShareViews)
	}
}

func TestShareImageSVGUsesThemePaletteAndLocalizedLabels(t *testing.T) {
	store := newMockStore()
	store.testsByCode["THEME1"] = &model.SpeedTest{ShareCode: "THEME1", DownloadMbps: 20, UploadMbps: 5, PingMs: 3, Timestamp: time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)}
	handler := NewShareImageHandler(store)
	router := chi.NewRouter()
	router.MethodFunc(http.MethodGet, "/s/{code}.svg", handler.GetShareSVG)
	request := httptest.NewRequest(http.MethodGet, "/s/THEME1.svg?lang=fr", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	body := recorder.Body.String()
	for _, expected := range []string{`lang="fr"`, `fill="#ffffff"`, `fill="#0969da"`, ">Téléchargement<", ">Envoi<"} {
		if !strings.Contains(body, expected) {
			t.Errorf("light French share image is missing %q", expected)
		}
	}
	if !strings.Contains(recorder.Header().Get("Vary"), "Sec-CH-Prefers-Color-Scheme") {
		t.Error("share image response does not vary for automatic theme preference")
	}
}

func TestShareImageHandlersReportMissingAndStoreErrors(t *testing.T) {
	for _, tt := range []struct {
		name    string
		request string
		handler func(*ShareImageHandler, http.ResponseWriter, *http.Request)
	}{
		{name: "PNG", request: "/share/{code}.png", handler: (*ShareImageHandler).GetSharePNG},
		{name: "SVG", request: "/share/{code}.svg", handler: (*ShareImageHandler).GetShareSVG},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, failure := range []struct {
				name string
				err  error
				want int
			}{
				{name: "missing result", want: http.StatusNotFound},
				{name: "database failure", err: errDB, want: http.StatusInternalServerError},
			} {
				t.Run(failure.name, func(t *testing.T) {
					store := newMockStore()
					store.errGetByShareCode = failure.err
					handler := NewShareImageHandler(store)
					router := chi.NewRouter()
					router.MethodFunc(http.MethodGet, tt.request, func(w http.ResponseWriter, r *http.Request) {
						tt.handler(handler, w, r)
					})
					path := strings.ReplaceAll(tt.request, "{code}", "missing")
					recorder := httptest.NewRecorder()
					router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
					if recorder.Code != failure.want {
						t.Errorf("status = %d, want %d", recorder.Code, failure.want)
					}
				})
			}
		})
	}
}
