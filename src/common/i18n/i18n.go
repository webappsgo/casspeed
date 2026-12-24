// Package i18n embeds the shared locale catalog used by every CasSpeed binary.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

//go:embed locales/*.json
var localeFS embed.FS

var (
	englishOnce sync.Once
	english     *Catalog
)

type Metadata struct {
	Language         string   `json:"language"`
	Name             string   `json:"name"`
	Native           string   `json:"native_name"`
	Direction        string   `json:"direction"`
	PluralCategories []string `json:"plural_categories"`
	Version          string   `json:"version"`
}

type Catalog struct {
	Meta     Metadata
	Messages map[string]any
}

func Supported() ([]Metadata, error) {
	files, err := fs.Glob(localeFS, "locales/*.json")
	if err != nil {
		return nil, fmt.Errorf("list embedded locales: %w", err)
	}
	result := make([]Metadata, 0, len(files))
	for _, file := range files {
		catalog, err := Load(path.Base(file[:len(file)-len(path.Ext(file))]))
		if err != nil {
			return nil, err
		}
		result = append(result, catalog.Meta)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Language < result[j].Language })
	return result, nil
}

func Load(language string) (*Catalog, error) {
	language = strings.ToLower(strings.TrimSpace(language))
	data, err := localeFS.ReadFile("locales/" + language + ".json")
	if err != nil {
		return nil, fmt.Errorf("read embedded locale %q: %w", language, err)
	}
	var decoded struct {
		Meta     Metadata       `json:"meta"`
		Messages map[string]any `json:"-"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, fmt.Errorf("decode embedded locale %q: %w", language, err)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("decode embedded locale messages %q: %w", language, err)
	}
	delete(root, "meta")
	decoded.Messages = root
	if decoded.Meta.Language != language || (decoded.Meta.Direction != "ltr" && decoded.Meta.Direction != "rtl") {
		return nil, fmt.Errorf("locale %q has invalid metadata", language)
	}
	return &Catalog{Meta: decoded.Meta, Messages: decoded.Messages}, nil
}

func JSON(language string) ([]byte, error) {
	language = strings.ToLower(strings.TrimSpace(language))
	if _, err := Load(language); err != nil {
		return nil, err
	}
	data, err := localeFS.ReadFile("locales/" + language + ".json")
	if err != nil {
		return nil, fmt.Errorf("read embedded locale %q: %w", language, err)
	}
	return data, nil
}

func Resolve(language string) (*Catalog, error) {
	return Load(Normalize(language))
}

func Normalize(language string) string {
	language = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(language, "_", "-")))
	metadata, err := Supported()
	if err != nil {
		return "en"
	}
	for _, locale := range metadata {
		if language == strings.ToLower(locale.Language) {
			return locale.Language
		}
	}
	base := strings.SplitN(language, "-", 2)[0]
	for _, locale := range metadata {
		if base == strings.ToLower(locale.Language) {
			return locale.Language
		}
	}
	return "en"
}

// IsSupportedTag reports whether a language tag maps to an embedded locale.
func IsSupportedTag(language string) bool {
	language = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(language, "_", "-")))
	metadata, err := Supported()
	if err != nil {
		return false
	}
	base := strings.SplitN(language, "-", 2)[0]
	for _, locale := range metadata {
		code := strings.ToLower(locale.Language)
		if language == code || base == code {
			return true
		}
	}
	return false
}

// RequestCatalog resolves the request language using the shared query, cookie,
// and Accept-Language preference order.
func RequestCatalog(r *http.Request) *Catalog {
	candidates := []string{r.URL.Query().Get("lang")}
	if cookie, err := r.Cookie("lang"); err == nil {
		candidates = append(candidates, cookie.Value)
	}
	for _, value := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		candidates = append(candidates, strings.TrimSpace(strings.SplitN(value, ";", 2)[0]))
	}
	for _, candidate := range candidates {
		if IsSupportedTag(candidate) {
			catalog, err := Resolve(candidate)
			if err == nil {
				return catalog
			}
		}
	}
	catalog, _ := Resolve("en")
	return catalog
}

// HTTPErrorMessage returns a localized user-facing message for an HTTP status.
func HTTPErrorMessage(r *http.Request, status int) string {
	key := "errors.http_500_message"
	switch status {
	case http.StatusBadRequest, http.StatusRequestTimeout, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		key = "errors.http_400_message"
	case http.StatusUnauthorized:
		key = "errors.http_401_message"
	case http.StatusForbidden, http.StatusMisdirectedRequest:
		key = "errors.http_403_message"
	case http.StatusNotFound, http.StatusGone:
		key = "errors.http_404_message"
	case http.StatusConflict:
		key = "errors.http_409_message"
	case http.StatusMethodNotAllowed:
		key = "errors.http_405_message"
	case http.StatusTooManyRequests:
		key = "errors.http_429_message"
	case http.StatusBadGateway:
		key = "errors.http_502_message"
	case http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		key = "errors.http_503_message"
	}
	return RequestCatalog(r).T(key, nil)
}

func (c *Catalog) T(key string, values map[string]string) string {
	message, ok := lookup(c.Messages, key)
	if !ok && c.Meta.Language != "en" {
		englishOnce.Do(func() {
			english, _ = Load("en")
		})
		if english != nil {
			message, ok = lookup(english.Messages, key)
		}
	}
	if !ok {
		return key
	}
	return interpolate(message, values)
}

// Plural selects the locale's CLDR cardinal category and interpolates named values.
func (c *Catalog) Plural(key string, count int, values map[string]string) string {
	value, ok := lookupValue(c.Messages, key)
	if !ok && c.Meta.Language != "en" {
		englishOnce.Do(func() { english, _ = Load("en") })
		if english != nil {
			value, ok = lookupValue(english.Messages, key)
		}
	}
	if !ok {
		return key
	}
	forms, ok := value.(map[string]any)
	if !ok {
		return key
	}
	if count == 0 {
		if text, exists := forms["zero"].(string); exists {
			return interpolate(text, addCount(values, count))
		}
	}
	tag, err := language.Parse(c.Meta.Language)
	if err != nil {
		tag = language.English
	}
	form := plural.Cardinal.MatchPlural(tag, count, 0, 0, 0, 0)
	category := map[plural.Form]string{plural.Zero: "zero", plural.One: "one", plural.Two: "two", plural.Few: "few", plural.Many: "many", plural.Other: "other"}[form]
	text, exists := forms[category].(string)
	if !exists {
		text, exists = forms["other"].(string)
	}
	if !exists {
		return key
	}
	return interpolate(text, addCount(values, count))
}

// FormatTimeInZone formats a timestamp with the locale's datetime layout and
// an explicit timezone. A nil timezone is treated as UTC, never the host zone.
func FormatTimeInZone(value time.Time, language string, zone *time.Location) string {
	if zone == nil {
		zone = time.UTC
	}
	catalog, _ := Resolve(language)
	layout := catalogFormat(catalog, "format.datetime", "January 02, 2006 at 15:04:05 MST")
	return localizeFormattedValue(value.In(zone).Format(layout), catalog)
}

// FormatDateInZone formats a calendar date with the locale's date layout or
// the user's explicitly selected date format.
func FormatDateInZone(value time.Time, language string, zone *time.Location, preference string) string {
	if zone == nil {
		zone = time.UTC
	}
	catalog, _ := Resolve(language)
	layout := dateLayout(catalog, preference)
	return localizeFormattedValue(value.In(zone).Format(layout), catalog)
}

// FormatClockInZone formats a clock time with the locale's time layout or the
// user's explicitly selected 12-hour or 24-hour preference.
func FormatClockInZone(value time.Time, language string, zone *time.Location, preference string) string {
	if zone == nil {
		zone = time.UTC
	}
	catalog, _ := Resolve(language)
	layout := clockLayout(catalog, preference)
	return localizeFormattedValue(value.In(zone).Format(layout), catalog)
}

// FormatTimeWithPreferencesInZone combines date and time preferences for an
// account while retaining the locale's datetime layout when both are automatic.
func FormatTimeWithPreferencesInZone(value time.Time, language string, zone *time.Location, datePreference, timePreference string) string {
	if datePreference == "" || datePreference == "auto" {
		if timePreference == "" || timePreference == "auto" {
			return FormatTimeInZone(value, language, zone)
		}
	}
	if zone == nil {
		zone = time.UTC
	}
	catalog, _ := Resolve(language)
	local := value.In(zone)
	date := local.Format(dateLayout(catalog, datePreference))
	clock := local.Format(clockLayout(catalog, timePreference))
	abbreviation, _ := local.Zone()
	return localizeFormattedValue(date+" "+clock+" "+abbreviation, catalog)
}

func dateLayout(catalog *Catalog, preference string) string {
	switch preference {
	case "YYYY-MM-DD":
		return "2006-01-02"
	case "MM/DD/YYYY":
		return "01/02/2006"
	case "DD/MM/YYYY":
		return "02/01/2006"
	default:
		return catalogFormat(catalog, "format.date", "01/02/2006")
	}
}

func clockLayout(catalog *Catalog, preference string) string {
	switch preference {
	case "12h":
		return "3:04 PM"
	case "24h":
		return "15:04"
	default:
		return catalogFormat(catalog, "format.time", "3:04 PM")
	}
}

func catalogFormat(catalog *Catalog, key, fallback string) string {
	if catalog != nil {
		if value, ok := lookup(catalog.Messages, key); ok && value != "" {
			return value
		}
	}
	return fallback
}

func localizeFormattedValue(value string, catalog *Catalog) string {
	am := catalogFormat(catalog, "format.am", "AM")
	pm := catalogFormat(catalog, "format.pm", "PM")
	value = strings.ReplaceAll(value, "AM", am)
	value = strings.ReplaceAll(value, "PM", pm)
	digits := []rune(catalogFormat(catalog, "format.digits", "0123456789"))
	if len(digits) != 10 {
		return value
	}
	return strings.Map(func(char rune) rune {
		if char >= '0' && char <= '9' {
			return digits[char-'0']
		}
		return char
	}, value)
}

func addCount(values map[string]string, count int) map[string]string {
	result := make(map[string]string, len(values)+1)
	for key, value := range values {
		result[key] = value
	}
	result["count"] = fmt.Sprint(count)
	return result
}

func interpolate(message string, values map[string]string) string {
	for name, value := range values {
		message = strings.ReplaceAll(message, "{"+name+"}", value)
	}
	return message
}

func lookupValue(messages map[string]any, key string) (any, bool) {
	var current any = messages
	for _, part := range strings.Split(key, ".") {
		group, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = group[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func lookup(messages map[string]any, key string) (string, bool) {
	var current any = messages
	for _, part := range strings.Split(key, ".") {
		group, ok := current.(map[string]any)
		if !ok {
			return "", false
		}
		current, ok = group[part]
		if !ok {
			return "", false
		}
	}
	message, ok := current.(string)
	return message, ok
}
