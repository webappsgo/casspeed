package handler

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	requestutil "github.com/casapps/casspeed/src/common/httputil"
	"github.com/casapps/casspeed/src/common/i18n"
	sharedtheme "github.com/casapps/casspeed/src/common/theme"
	"github.com/casapps/casspeed/src/server/fontassets"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
	"github.com/go-text/typesetting/di"
	textfont "github.com/go-text/typesetting/font"
	textopentype "github.com/go-text/typesetting/font/opentype"
	"github.com/go-text/typesetting/language"
	"github.com/go-text/typesetting/shaping"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

type ShareImageHandler struct {
	store store.Store
}

type shareImagePalette struct {
	background color.RGBA
	surface    color.RGBA
	accent     color.RGBA
	text       color.RGBA
	muted      color.RGBA
}

var shareFontState struct {
	once    sync.Once
	render  sync.Mutex
	regular *textfont.Face
	arabic  *textfont.Face
	err     error
}

func shareFonts() (*textfont.Face, *textfont.Face, error) {
	shareFontState.once.Do(func() {
		regularData, err := fontassets.FS.ReadFile("fonts/NotoSans.ttf")
		if err != nil {
			shareFontState.err = err
			return
		}
		shareFontState.regular, shareFontState.err = textfont.ParseTTF(bytes.NewReader(regularData))
		if shareFontState.err != nil {
			return
		}
		arabicData, err := fontassets.FS.ReadFile("fonts/NotoSansArabic.ttf")
		if err != nil {
			shareFontState.err = err
			return
		}
		shareFontState.arabic, shareFontState.err = textfont.ParseTTF(bytes.NewReader(arabicData))
	})
	return shareFontState.regular, shareFontState.arabic, shareFontState.err
}

func shareThemeMode(r *http.Request) string {
	mode := "dark"
	if cookie, err := r.Cookie("theme"); err == nil {
		mode = cookie.Value
	}
	if mode == "auto" {
		mode = "dark"
		if strings.EqualFold(r.Header.Get("Sec-CH-Prefers-Color-Scheme"), "light") {
			mode = "light"
		}
	}
	return mode
}

func sharePalette(r *http.Request) shareImagePalette {
	colors := sharedtheme.GetThemePalette(shareThemeMode(r))
	return shareImagePalette{
		background: rgbaFromHex(colors.Background),
		surface:    rgbaFromHex(colors.Surface),
		accent:     rgbaFromHex(colors.Primary),
		text:       rgbaFromHex(colors.Foreground),
		muted:      rgbaFromHex(colors.Muted),
	}
}

func rgbaFromHex(value string) color.RGBA {
	raw, err := hex.DecodeString(strings.TrimPrefix(value, "#"))
	if err != nil || len(raw) != 3 {
		return color.RGBA{A: 255}
	}
	return color.RGBA{R: raw[0], G: raw[1], B: raw[2], A: 255}
}

func NewShareImageHandler(st store.Store) *ShareImageHandler {
	return &ShareImageHandler{store: st}
}

func (h *ShareImageHandler) GetSharePNG(w http.ResponseWriter, r *http.Request) {
	shareCode := chi.URLParam(r, "code")

	test, err := h.store.GetSpeedTestByShareCode(r.Context(), shareCode)
	if err != nil {
		http.Error(w, handlerCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}

	if test == nil {
		http.Error(w, handlerCatalog(r).T("errors.http_404_message", nil), http.StatusNotFound)
		return
	}

	if !requestutil.IsHeadRequest(r.Context()) {
		if err := h.store.IncrementShareViews(r.Context(), shareCode); err != nil {
			http.Error(w, handlerCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
			return
		}
	}

	palette := sharePalette(r)
	catalog := handlerCatalog(r)
	labels := map[string]string{
		"brand": "CASSPEED", "download": catalog.T("result_page.download", nil), "upload": catalog.T("result_page.upload", nil),
		"ping": catalog.T("result_page.ping", nil), "jitter": catalog.T("result_page.jitter", nil),
		"packet_loss": catalog.T("result_page.packet_loss", nil),
	}
	img := image.NewRGBA(image.Rect(0, 0, 1200, 630))
	draw.Draw(img, img.Bounds(), &image.Uniform{C: palette.background}, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(56, 48, 1144, 582), &image.Uniform{C: palette.surface}, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(56, 48, 66, 582), &image.Uniform{C: palette.accent}, image.Point{}, draw.Src)
	if err := drawShareText(img, 100, 88, labels["brand"], palette.accent, 32); err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	for _, text := range []struct {
		x, y, size int
		value      string
		color      color.Color
	}{
		{100, 175, 20, labels["download"], palette.muted}, {100, 218, 64, fmt.Sprintf("%.1f Mbps", test.DownloadMbps), palette.text},
		{620, 175, 20, labels["upload"], palette.muted}, {620, 218, 64, fmt.Sprintf("%.1f Mbps", test.UploadMbps), palette.text},
		{100, 365, 20, labels["ping"], palette.muted}, {100, 408, 50, fmt.Sprintf("%.1f ms", test.PingMs), palette.text},
		{390, 365, 20, labels["jitter"], palette.muted}, {390, 408, 50, fmt.Sprintf("%.1f ms", test.JitterMs), palette.text},
		{680, 365, 20, labels["packet_loss"], palette.muted}, {680, 408, 50, fmt.Sprintf("%.1f%%", test.PacketLoss), palette.text},
		{100, 515, 15, h.formattedTimestamp(r, test.Timestamp, catalog), palette.muted},
	} {
		if err := drawShareText(img, text.x, text.y, text.value, text.color, text.size); err != nil {
			http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
			return
		}
	}
	buf := new(bytes.Buffer)
	if err := png.Encode(buf, img); err != nil {
		http.Error(w, handlerCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Add("Vary", "Cookie, Accept-Language, Sec-CH-Prefers-Color-Scheme")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(buf.Bytes())
}

func (h *ShareImageHandler) GetShareSVG(w http.ResponseWriter, r *http.Request) {
	shareCode := chi.URLParam(r, "code")

	test, err := h.store.GetSpeedTestByShareCode(r.Context(), shareCode)
	if err != nil {
		http.Error(w, handlerCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}

	if test == nil {
		http.Error(w, handlerCatalog(r).T("errors.http_404_message", nil), http.StatusNotFound)
		return
	}

	if !requestutil.IsHeadRequest(r.Context()) {
		if err := h.store.IncrementShareViews(r.Context(), shareCode); err != nil {
			http.Error(w, handlerCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
			return
		}
	}

	catalog := handlerCatalog(r)
	colors := sharedtheme.GetThemePalette(shareThemeMode(r))
	labels := map[string]string{
		"title":    catalog.T("result_page.title", nil),
		"download": catalog.T("result_page.download", nil), "upload": catalog.T("result_page.upload", nil),
		"ping": catalog.T("result_page.ping", nil), "jitter": catalog.T("result_page.jitter", nil),
		"packet_loss": catalog.T("result_page.packet_loss", nil), "tested": catalog.T("result_page.tested", nil),
	}
	description := catalog.T("result_page.share_description", map[string]string{
		"download": fmt.Sprintf("%.1f", test.DownloadMbps), "upload": fmt.Sprintf("%.1f", test.UploadMbps),
		"ping": fmt.Sprintf("%.1f", test.PingMs),
	})
	escape := html.EscapeString
	svg := fmt.Sprintf(`<svg width="1200" height="630" role="img" aria-labelledby="share-title share-description" lang="%s" xml:lang="%s" dir="%s" xmlns="http://www.w3.org/2000/svg">
  <title id="share-title">%s</title>
  <desc id="share-description">%s</desc>
  <rect width="1200" height="630" fill="%s"/>
  <rect x="56" y="48" width="1088" height="534" rx="20" fill="%s"/>
  <rect x="56" y="48" width="10" height="534" fill="%s"/>
  <text x="100" y="125" font-family="system-ui,sans-serif" font-size="42" font-weight="700" fill="%s">CASSPEED</text>
  <text x="100" y="205" font-family="system-ui,sans-serif" font-size="20" fill="%s">%s</text>
  <text x="100" y="275" font-family="system-ui,sans-serif" font-size="50" font-weight="700" fill="%s">%.1f Mbps</text>
  <text x="620" y="205" font-family="system-ui,sans-serif" font-size="20" fill="%s">%s</text>
  <text x="620" y="275" font-family="system-ui,sans-serif" font-size="50" font-weight="700" fill="%s">%.1f Mbps</text>
  <text x="100" y="390" font-family="system-ui,sans-serif" font-size="20" fill="%s">%s</text>
  <text x="100" y="445" font-family="system-ui,sans-serif" font-size="36" font-weight="700" fill="%s">%.1f ms</text>
  <text x="390" y="390" font-family="system-ui,sans-serif" font-size="20" fill="%s">%s</text>
  <text x="390" y="445" font-family="system-ui,sans-serif" font-size="36" font-weight="700" fill="%s">%.1f ms</text>
  <text x="680" y="390" font-family="system-ui,sans-serif" font-size="20" fill="%s">%s</text>
  <text x="680" y="445" font-family="system-ui,sans-serif" font-size="36" font-weight="700" fill="%s">%.1f%%</text>
  <text x="100" y="535" font-family="system-ui,sans-serif" font-size="16" fill="%s">%s: %s</text>
</svg>`,
		catalog.Meta.Language, catalog.Meta.Language, catalog.Meta.Direction, escape(labels["title"]), escape(description),
		colors.Background, colors.Surface, colors.Primary, colors.Primary, colors.Muted, escape(labels["download"]), colors.Foreground, test.DownloadMbps,
		colors.Muted, escape(labels["upload"]), colors.Foreground, test.UploadMbps,
		colors.Muted, escape(labels["ping"]), colors.Foreground, test.PingMs,
		colors.Muted, escape(labels["jitter"]), colors.Foreground, test.JitterMs,
		colors.Muted, escape(labels["packet_loss"]), colors.Foreground, test.PacketLoss,
		colors.Muted, escape(labels["tested"]), escape(h.formattedTimestamp(r, test.Timestamp, catalog)))

	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Add("Vary", "Cookie, Accept-Language, Sec-CH-Prefers-Color-Scheme")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = fmt.Fprint(w, svg)
}

func (h *ShareImageHandler) formattedTimestamp(r *http.Request, value time.Time, catalog *i18n.Catalog) string {
	zone := time.UTC
	if shareImageRequestIsTorOrI2P(r) {
		return i18n.FormatTimeInZone(value, catalog.Meta.Language, time.UTC)
	}
	zoneName := strings.TrimSpace(os.Getenv("TZ"))
	if zoneName == "" {
		zoneName = "America/New_York"
	}
	if location, err := time.LoadLocation(zoneName); err == nil {
		zone = location
	}
	if !shareImageRequestIsTorOrI2P(r) {
		if cookie, err := r.Cookie("user_session"); err == nil && cookie.Value != "" {
			if session, err := h.store.GetSession(r.Context(), cookie.Value); err == nil && session != nil && session.ExpiresAt.After(time.Now()) {
				if user, err := h.store.GetUser(r.Context(), session.UserID); err == nil && user != nil {
					if location, err := time.LoadLocation(strings.TrimSpace(user.Timezone)); err == nil {
						zone = location
					}
					datePreference, timePreference := "auto", "auto"
					if settingsStore, ok := h.store.(store.UserSettingsReader); ok {
						if settings, err := settingsStore.GetUserSettings(r.Context(), session.UserID); err == nil && settings != nil {
							datePreference, timePreference = settings.DateFormat, settings.TimeFormat
						}
					}
					return i18n.FormatTimeWithPreferencesInZone(value, catalog.Meta.Language, zone, datePreference, timePreference)
				}
			}
		}
		zoneName := strings.TrimSpace(os.Getenv("TZ"))
		if zoneName == "" {
			zoneName = "America/New_York"
		}
		if location, err := time.LoadLocation(zoneName); err == nil {
			zone = location
		}
	}
	return i18n.FormatTimeInZone(value, catalog.Meta.Language, zone)
}

func shareImageRequestIsTorOrI2P(r *http.Request) bool {
	host := strings.TrimSpace(strings.ToLower(r.Host))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	host = strings.Trim(host, "[]")
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func drawShareText(img *image.RGBA, x, top int, text string, col color.Color, size int) error {
	regular, arabic, err := shareFonts()
	if err != nil {
		return fmt.Errorf("load share image fonts: %w", err)
	}
	runes := []rune(text)
	if len(runes) == 0 {
		return nil
	}
	shareFontState.render.Lock()
	defer shareFontState.render.Unlock()
	face := regular
	direction := di.DirectionLTR
	for _, r := range runes {
		if language.LookupScript(r).String() == "Arab" {
			face = arabic
			direction = di.DirectionRTL
			break
		}
	}
	output := (&shaping.HarfbuzzShaper{}).Shape(shaping.Input{
		Text: runes, RunStart: 0, RunEnd: len(runes), Direction: direction, Face: face,
		Size: fixed.I(size), Script: language.LookupScript(runes[0]),
	})
	baseline := top + size
	penX := 0
	for _, glyph := range output.Glyphs {
		if outline, ok := face.GlyphDataOutline(glyph.GlyphID); ok {
			glyphX := x + penX + glyph.XBearing.Round()
			glyphY := baseline - glyph.YBearing.Round()
			glyphWidth := max(1, glyph.Width.Round()+2)
			glyphHeight := max(1, -glyph.Height.Round()+2)
			rasterizer := vector.NewRasterizer(glyphWidth, glyphHeight)
			scale := float32(size) / float32(face.Upem())
			pathOpen := false
			for _, segment := range outline.Segments {
				point := func(index int) (float32, float32) {
					arg := segment.Args[index]
					return arg.X*scale - float32(glyph.XBearing)/64, float32(glyph.YBearing)/64 - arg.Y*scale
				}
				switch segment.Op {
				case textopentype.SegmentOpMoveTo:
					if pathOpen {
						rasterizer.ClosePath()
					}
					a, b := point(0)
					rasterizer.MoveTo(a, b)
					pathOpen = true
				case textopentype.SegmentOpLineTo:
					a, b := point(0)
					rasterizer.LineTo(a, b)
				case textopentype.SegmentOpQuadTo:
					a, b := point(0)
					c, d := point(1)
					rasterizer.QuadTo(a, b, c, d)
				case textopentype.SegmentOpCubeTo:
					a, b := point(0)
					c, d := point(1)
					e, f := point(2)
					rasterizer.CubeTo(a, b, c, d, e, f)
				}
			}
			if pathOpen {
				rasterizer.ClosePath()
			}
			rasterizer.Draw(img, image.Rect(glyphX, glyphY, glyphX+glyphWidth, glyphY+glyphHeight), &image.Uniform{C: col}, image.Point{})
		}
		penX += glyph.Advance.Round()
	}
	return nil
}
