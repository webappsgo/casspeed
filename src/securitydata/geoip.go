package securitydata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const (
	geoIPRefreshAge    = 21 * 24 * time.Hour
	geoIPRequestLimit  = 10 * time.Minute
	geoIPDatabaseLimit = int64(1 << 30)
)

type geoIPSource struct {
	ID       string
	Filename string
	URL      string
	Type     string
	Address  string
}

// GeoIPDatabaseInfo reports the public metadata exposed for one local database.
type GeoIPDatabaseInfo struct {
	File         string `json:"file"`
	DatabaseType string `json:"database_type"`
	BuildEpoch   int64  `json:"build_epoch"`
	Size         int64  `json:"size"`
}

var geoIPSources = []geoIPSource{
	{ID: "asn", Filename: "origin-asn.mmdb", URL: "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb", Type: "ASN (compat=GeoLite2-ASN)", Address: "8.8.8.8"},
	{ID: "country", Filename: "user-country.mmdb", URL: "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb", Type: "Country (compat=GeoLite2-Country)", Address: "8.8.8.8"},
	{ID: "city_ipv4", Filename: "dbip-city-ipv4.mmdb", URL: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb", Type: "city ipv4", Address: "8.8.8.8"},
	{ID: "city_ipv6", Filename: "dbip-city-ipv6.mmdb", URL: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb", Type: "city ipv6", Address: "2001:4860:4860::8888"},
}

var geoIPValidationCache = struct {
	sync.RWMutex
	entries map[string]geoIPValidationResult
}{entries: make(map[string]geoIPValidationResult)}

type geoIPValidationResult struct {
	fileInfo os.FileInfo
	valid    bool
}

// GeoIPService caches validated readers and reloads a database after atomic replacement.
type GeoIPService struct {
	directory string
	mu        sync.RWMutex
	readers   map[string]*geoIPReader
}

type geoIPReader struct {
	reader   *maxminddb.Reader
	fileInfo os.FileInfo
}

type geoIPCountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type geoIPASNRecord struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

type geoIPCityRecord struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Postcode    string  `maxminddb:"postcode"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Timezone    string  `maxminddb:"timezone"`
}

// GeoIPRecord contains the available country, city and autonomous-system data.
type GeoIPRecord struct {
	CountryCode  string
	City         string
	State1       string
	State2       string
	Postcode     string
	Latitude     float64
	Longitude    float64
	Timezone     string
	ASN          uint
	Organization string
}

// NewGeoIPService creates a lookup service for the configured data directory.
func NewGeoIPService(directory string) *GeoIPService {
	return &GeoIPService{directory: directory, readers: make(map[string]*geoIPReader)}
}

// Country returns the country code, database availability and record presence.
func (service *GeoIPService) Country(address net.IP) (string, bool, bool) {
	if address == nil || address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() || address.IsMulticast() {
		return "", true, false
	}
	reader, available := service.reader("country")
	if !available {
		return "", false, false
	}
	service.mu.RLock()
	cached := service.readers["country"]
	if cached == nil || cached.reader != reader {
		service.mu.RUnlock()
		return "", false, false
	}
	var record geoIPCountryRecord
	err := cached.reader.Lookup(address, &record)
	service.mu.RUnlock()
	return geoIPCountryResult(record.Country.ISOCode, err)
}

func geoIPCountryResult(country string, lookupErr error) (string, bool, bool) {
	if lookupErr != nil {
		return "", false, false
	}
	code := strings.ToUpper(strings.TrimSpace(country))
	if len(code) != 2 {
		return "", true, false
	}
	return code, true, true
}

// Lookup returns any available GeoIP details and whether the required databases loaded.
func (service *GeoIPService) Lookup(address net.IP) (GeoIPRecord, bool) {
	if address == nil || address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() || address.IsMulticast() {
		return GeoIPRecord{}, false
	}
	record := GeoIPRecord{}
	anyAvailable := false
	if country, available, found := service.Country(address); available && found {
		record.CountryCode = country
		anyAvailable = true
	} else if available {
		anyAvailable = true
	}
	cityID := "city_ipv6"
	if address.To4() != nil {
		cityID = "city_ipv4"
	}
	cityReader, cityAvailable := service.reader(cityID)
	if cityAvailable {
		anyAvailable = true
		service.mu.RLock()
		if cached := service.readers[cityID]; cached != nil && cached.reader == cityReader {
			var city geoIPCityRecord
			if cityReader.Lookup(address, &city) == nil {
				record.City = city.City
				if record.CountryCode == "" {
					record.CountryCode = strings.ToUpper(strings.TrimSpace(city.CountryCode))
				}
				record.State1, record.State2 = city.State1, city.State2
				record.Postcode, record.Latitude, record.Longitude, record.Timezone = city.Postcode, city.Latitude, city.Longitude, city.Timezone
			}
		}
		service.mu.RUnlock()
	}
	if asnReader, available := service.reader("asn"); available {
		anyAvailable = true
		service.mu.RLock()
		if cached := service.readers["asn"]; cached != nil && cached.reader == asnReader {
			var asn geoIPASNRecord
			if asnReader.Lookup(address, &asn) == nil {
				record.ASN, record.Organization = asn.Number, asn.Organization
			}
		}
		service.mu.RUnlock()
	}
	return record, anyAvailable
}

// Close releases open MMDB readers.
func (service *GeoIPService) Close() {
	service.mu.Lock()
	defer service.mu.Unlock()
	for id, cached := range service.readers {
		_ = cached.reader.Close()
		delete(service.readers, id)
	}
}

func (service *GeoIPService) reader(id string) (*maxminddb.Reader, bool) {
	var source *geoIPSource
	for index := range geoIPSources {
		if geoIPSources[index].ID == id {
			source = &geoIPSources[index]
			break
		}
	}
	if source == nil {
		return nil, false
	}
	path := filepath.Join(service.directory, source.Filename)
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	service.mu.RLock()
	cached := service.readers[id]
	if cached != nil && geoIPFileInfoMatches(cached.fileInfo, info) {
		reader := cached.reader
		service.mu.RUnlock()
		return reader, true
	}
	service.mu.RUnlock()
	service.mu.Lock()
	defer service.mu.Unlock()
	if cached = service.readers[id]; cached != nil && geoIPFileInfoMatches(cached.fileInfo, info) {
		return cached.reader, true
	}
	reader, err := maxminddb.Open(path)
	if err != nil || reader.Metadata.DatabaseType != source.Type {
		if reader != nil {
			_ = reader.Close()
		}
		return nil, false
	}
	service.readers[id] = &geoIPReader{reader: reader, fileInfo: info}
	if cached != nil {
		_ = cached.reader.Close()
	}
	return reader, true
}

func geoIPFileInfoMatches(previous, current os.FileInfo) bool {
	return previous != nil && current != nil && previous.Size() == current.Size() && previous.ModTime().Equal(current.ModTime()) && os.SameFile(previous, current)
}

// GeoIPDatabaseIDs returns the independent database IDs used by storage and health.
func GeoIPDatabaseIDs() []string {
	ids := make([]string, 0, len(geoIPSources))
	for _, source := range geoIPSources {
		ids = append(ids, source.ID)
	}
	return ids
}

// GeoIPDatabaseType returns the required MMDB metadata type for a database ID.
func GeoIPDatabaseType(id string) (string, bool) {
	for _, source := range geoIPSources {
		if source.ID == id {
			return source.Type, true
		}
	}
	return "", false
}

// GeoIPDatabaseMetadata returns the expected source metadata and live file metadata.
func GeoIPDatabaseMetadata(directory, id string) (GeoIPDatabaseInfo, bool) {
	for _, source := range geoIPSources {
		if source.ID != id {
			continue
		}
		info := GeoIPDatabaseInfo{File: source.Filename, DatabaseType: source.Type}
		path := filepath.Join(directory, source.Filename)
		fileInfo, err := os.Stat(path)
		if err != nil || !fileInfo.Mode().IsRegular() {
			return info, true
		}
		info.Size = fileInfo.Size()
		reader, err := maxminddb.Open(path)
		if err != nil {
			info.Size = 0
			return info, true
		}
		if reader.Metadata.DatabaseType == source.Type {
			info.BuildEpoch = int64(reader.Metadata.BuildEpoch)
		} else {
			info.Size = 0
		}
		_ = reader.Close()
		return info, true
	}
	return GeoIPDatabaseInfo{}, false
}

// UpdateGeoIP updates every database independently and joins source failures.
func UpdateGeoIP(ctx context.Context, directory string, client *http.Client) error {
	if strings.TrimSpace(directory) == "" {
		return errors.New("GeoIP database directory is required")
	}
	if client == nil {
		client = http.DefaultClient
	}
	var updateErrors []error
	for _, source := range geoIPSources {
		if err := updateGeoIPSource(ctx, client, directory, source); err != nil {
			updateErrors = append(updateErrors, fmt.Errorf("%s: %w", source.ID, err))
		}
	}
	return errors.Join(updateErrors...)
}

// GeoIPDatabaseHealth returns error for a missing or invalid copy and degraded for a stale copy.
func GeoIPDatabaseHealth(directory, id string, now time.Time) string {
	for _, source := range geoIPSources {
		if source.ID != id {
			continue
		}
		path := filepath.Join(directory, source.Filename)
		if !cachedGeoIPDatabaseValid(path, source, now) {
			return "degraded"
		}
		marker, err := os.ReadFile(filepath.Join(directory, source.ID+".last_updated"))
		if err != nil || !geoIPMarkerFresh(marker, now) {
			return "degraded"
		}
		return "ok"
	}
	return "degraded"
}

func geoIPMarkerFresh(marker []byte, now time.Time) bool {
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	return err == nil && now.Sub(updatedAt) <= geoIPRefreshAge && !updatedAt.After(now.Add(time.Minute))
}

func cachedGeoIPDatabaseValid(path string, source geoIPSource, now time.Time) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	geoIPValidationCache.RLock()
	cached, found := geoIPValidationCache.entries[path]
	if found && geoIPFileInfoMatches(cached.fileInfo, info) {
		geoIPValidationCache.RUnlock()
		return cached.valid
	}
	geoIPValidationCache.RUnlock()
	valid := validateGeoIPDatabase(path, source, now) == nil
	geoIPValidationCache.Lock()
	geoIPValidationCache.entries[path] = geoIPValidationResult{fileInfo: info, valid: valid}
	geoIPValidationCache.Unlock()
	return valid
}

func updateGeoIPSource(parent context.Context, client *http.Client, directory string, source geoIPSource) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create GeoIP directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure GeoIP directory: %w", err)
	}
	ctx, cancel := context.WithTimeout(parent, geoIPRequestLimit)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return fmt.Errorf("create download request: %w", err)
	}
	request.Header.Set("Accept", "application/octet-stream")
	downloadClient := *client
	previousRedirectPolicy := client.CheckRedirect
	downloadClient.CheckRedirect = func(redirect *http.Request, via []*http.Request) error {
		if !strings.EqualFold(redirect.URL.Scheme, "https") {
			return errors.New("GeoIP download redirect must use HTTPS")
		}
		if len(via) >= 10 {
			return errors.New("GeoIP download stopped after 10 redirects")
		}
		if previousRedirectPolicy != nil {
			return previousRedirectPolicy(redirect, via)
		}
		return nil
	}
	response, err := downloadClient.Do(request)
	if err != nil {
		return fmt.Errorf("download database: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned HTTP %d", response.StatusCode)
	}
	temporary, err := os.CreateTemp(directory, ".geoip-*.mmdb")
	if err != nil {
		return fmt.Errorf("create staging database: %w", err)
	}
	path := temporary.Name()
	defer func() { _ = os.Remove(path) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	written, err := io.Copy(temporary, io.LimitReader(response.Body, geoIPDatabaseLimit+1))
	if err != nil {
		_ = temporary.Close()
		return fmt.Errorf("read database: %w", err)
	}
	if written == 0 || written > geoIPDatabaseLimit || response.ContentLength >= 0 && written < response.ContentLength {
		_ = temporary.Close()
		return errors.New("downloaded database is empty, oversized, or short")
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := validateGeoIPDatabase(path, source, time.Now().UTC()); err != nil {
		return fmt.Errorf("validate downloaded database: %w", err)
	}
	finalPath := filepath.Join(directory, source.Filename)
	previousPath := finalPath + ".previous"
	if _, err := os.Stat(previousPath); err == nil {
		return errors.New("GeoIP replacement staging path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hadPrevious := false
	if _, err := os.Stat(finalPath); err == nil {
		if err := os.Rename(finalPath, previousPath); err != nil {
			return fmt.Errorf("stage current database: %w", err)
		}
		hadPrevious = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(path, finalPath); err != nil {
		if hadPrevious {
			_ = os.Rename(previousPath, finalPath)
		}
		return fmt.Errorf("replace database: %w", err)
	}
	if err := writeNVDMarkerAtomic(filepath.Join(directory, source.ID+".last_updated"), time.Now().UTC()); err != nil {
		_ = os.Remove(finalPath)
		if hadPrevious {
			_ = os.Rename(previousPath, finalPath)
		}
		return fmt.Errorf("write freshness marker: %w", err)
	}
	if hadPrevious {
		if err := os.Remove(previousPath); err != nil {
			return fmt.Errorf("remove prior database: %w", err)
		}
	}
	return nil
}

func validateGeoIPDatabase(path string, source geoIPSource, now time.Time) error {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return fmt.Errorf("open MMDB: %w", err)
	}
	defer func() { _ = reader.Close() }()
	metadata := reader.Metadata
	buildTime := time.Unix(int64(metadata.BuildEpoch), 0)
	if metadata.DatabaseType != source.Type || metadata.BuildEpoch == 0 || buildTime.Before(time.Unix(946684800, 0)) || buildTime.After(now.Add(24*time.Hour)) || metadata.NodeCount == 0 || metadata.NodeCount > 1<<29 || metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32 {
		return fmt.Errorf("MMDB metadata is invalid for database type %q", source.Type)
	}
	if source.ID == "city_ipv4" && metadata.IPVersion != 4 || source.ID == "city_ipv6" && metadata.IPVersion != 6 {
		return fmt.Errorf("MMDB IP version is invalid for database %s", source.ID)
	}
	var record map[string]any
	if err := reader.Lookup(net.ParseIP(source.Address), &record); err != nil {
		return fmt.Errorf("known public address lookup failed: %w", err)
	}
	if len(record) == 0 {
		return errors.New("known public address has no record")
	}
	return nil
}
