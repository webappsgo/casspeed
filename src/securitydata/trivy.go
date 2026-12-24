package securitydata

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const trivyLayerMediaType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"

// TrivyUpdater pulls and atomically replaces one Trivy vulnerability database.
type TrivyUpdater struct {
	Directory string
	Source    string
	Client    *http.Client
	Now       func() time.Time
}

type trivyManifest struct {
	Layers []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
	} `json:"layers"`
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
}

// ValidateTrivyDatabase checks that both required files are present and valid.
func ValidateTrivyDatabase(directory string) error {
	if _, err := readTrivyNextUpdate(filepath.Join(directory, "metadata.json")); err != nil {
		return fmt.Errorf("validate Trivy metadata: %w", err)
	}
	info, err := os.Stat(filepath.Join(directory, "trivy.db"))
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("trivy database is missing or empty")
	}
	return nil
}

// Update skips a valid database while its stored NextUpdate remains in future.
func (updater *TrivyUpdater) Update(ctx context.Context) error {
	if strings.TrimSpace(updater.Directory) == "" {
		return errors.New("trivy database directory is required")
	}
	err := updater.update(ctx)
	errorPath := filepath.Join(updater.Directory, ".last_error")
	if err != nil {
		kind := "transient"
		var failure *nvdFeedFailure
		if errors.As(err, &failure) && (failure.kind == "gone" || failure.kind == "configuration") {
			kind = failure.kind
		}
		if writeErr := writeNVDAtomic(errorPath, []byte(kind+"\n")); writeErr != nil {
			return errors.Join(err, fmt.Errorf("record Trivy failure state: %w", writeErr))
		}
		return err
	}
	if removeErr := os.Remove(errorPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return fmt.Errorf("clear Trivy failure state: %w", removeErr)
	}
	return nil
}

func (updater *TrivyUpdater) update(ctx context.Context) error {
	if strings.TrimSpace(updater.Source) == "" {
		return &nvdFeedFailure{message: "trivy database source is required", kind: "configuration"}
	}
	now := time.Now
	if updater.Now != nil {
		now = updater.Now
	}
	if next, err := readTrivyNextUpdate(filepath.Join(updater.Directory, "metadata.json")); err == nil && next.After(now()) {
		if info, statErr := os.Stat(filepath.Join(updater.Directory, "trivy.db")); statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
			return nil
		}
	}
	host, repository, reference, err := parseOCIReference(updater.Source)
	if err != nil {
		return &nvdFeedFailure{message: "invalid Trivy OCI source", kind: "configuration", cause: err}
	}
	client := updater.Client
	if client == nil {
		client = http.DefaultClient
	}
	base := "https://" + host + "/v2/" + repository
	manifest, err := fetchTrivyManifest(ctx, client, base, reference)
	if err != nil {
		return err
	}
	if len(manifest.Manifests) > 0 {
		digest := ""
		for _, entry := range manifest.Manifests {
			if entry.Platform.OS == "linux" && entry.Platform.Architecture == "amd64" {
				digest = entry.Digest
				break
			}
		}
		if digest == "" {
			return errors.New("trivy OCI manifest has no linux/amd64 image")
		}
		manifest, err = fetchTrivyManifest(ctx, client, base, digest)
		if err != nil {
			return err
		}
	}
	digest := ""
	for _, layer := range manifest.Layers {
		if layer.MediaType == trivyLayerMediaType {
			digest = layer.Digest
			break
		}
	}
	if digest == "" {
		return errors.New("trivy OCI manifest does not contain the vulnerability database layer")
	}
	return updater.downloadLayer(ctx, client, base+"/blobs/"+digest, now())
}

func parseOCIReference(source string) (string, string, string, error) {
	source = strings.TrimPrefix(strings.TrimSpace(source), "oci://")
	if strings.Contains(source, "://") || strings.ContainsAny(source, "?#@") {
		return "", "", "", errors.New("trivy source must be an OCI registry reference")
	}
	host, repository, found := strings.Cut(source, "/")
	if !found || host == "" || repository == "" || strings.Contains(host, "\\") {
		return "", "", "", errors.New("trivy source must include an HTTPS registry and repository")
	}
	registryURL, err := url.Parse("https://" + host)
	if err != nil || registryURL.Host == "" || registryURL.User != nil || registryURL.Path != "" {
		return "", "", "", errors.New("trivy source has an invalid registry")
	}
	for _, segment := range strings.Split(repository, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.Contains(segment, "\\") {
			return "", "", "", errors.New("trivy source contains an invalid repository path")
		}
	}
	reference := "latest"
	if colon := strings.LastIndex(repository, ":"); colon >= 0 {
		reference, repository = repository[colon+1:], repository[:colon]
	}
	if reference == "" || strings.Contains(reference, ":") {
		return "", "", "", errors.New("trivy source has an invalid tag")
	}
	return strings.ToLower(registryURL.Host), repository, reference, nil
}

func fetchTrivyManifest(ctx context.Context, client *http.Client, base, reference string) (trivyManifest, error) {
	address := base + "/manifests/" + url.PathEscape(reference)
	accept := "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"
	body, err := registryGET(ctx, client, address, accept)
	if err != nil {
		return trivyManifest{}, fmt.Errorf("fetch Trivy OCI manifest: %w", err)
	}
	var manifest trivyManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return trivyManifest{}, fmt.Errorf("decode Trivy OCI manifest: %w", err)
	}
	return manifest, nil
}

func registryGET(ctx context.Context, client *http.Client, address, accept string) ([]byte, error) {
	response, err := registryRequest(ctx, client, address, accept)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, nvdHTTPFailure(response.StatusCode, "Trivy registry", parseNVDRetryAfter(response.Header.Get("Retry-After"), time.Now()))
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 8<<20 {
		return nil, errors.New("registry manifest exceeds 8 MiB")
	}
	return body, nil
}

func registryRequest(ctx context.Context, client *http.Client, address, accept string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", accept)
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusUnauthorized {
		challenge := response.Header.Get("WWW-Authenticate")
		_ = response.Body.Close()
		token, err := registryBearerToken(ctx, client, challenge)
		if err != nil {
			return nil, err
		}
		request, err = http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("Accept", accept)
		request.Header.Set("Authorization", "Bearer "+token)
		response, err = client.Do(request)
		if err != nil {
			return nil, err
		}
	}
	return response, nil
}

func registryBearerToken(ctx context.Context, client *http.Client, challenge string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return "", errors.New("registry did not provide a bearer authentication challenge")
	}
	parameters := map[string]string{}
	for _, part := range strings.Split(challenge[len("Bearer "):], ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			parameters[strings.ToLower(key)] = strings.Trim(strings.TrimSpace(value), "\"")
		}
	}
	realm, err := url.Parse(parameters["realm"])
	if err != nil || realm.Scheme != "https" || realm.Host == "" {
		return "", errors.New("registry bearer challenge has an invalid token realm")
	}
	query := realm.Query()
	for _, key := range []string{"service", "scope"} {
		if parameters[key] != "" {
			query.Set(key, parameters[key])
		}
	}
	realm.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", nvdHTTPFailure(response.StatusCode, "Trivy token service", parseNVDRetryAfter(response.Header.Get("Retry-After"), time.Now()))
	}
	var result struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return "", err
	}
	if result.Token == "" {
		result.Token = result.AccessToken
	}
	if result.Token == "" {
		return "", errors.New("registry token response is empty")
	}
	return result.Token, nil
}

func (updater *TrivyUpdater) downloadLayer(ctx context.Context, client *http.Client, address string, updatedAt time.Time) error {
	response, err := registryRequest(ctx, client, address, "")
	if err != nil {
		return fmt.Errorf("download Trivy database layer: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nvdHTTPFailure(response.StatusCode, "Trivy database layer", parseNVDRetryAfter(response.Header.Get("Retry-After"), time.Now()))
	}
	digest, err := expectedLayerDigest(address)
	if err != nil {
		return err
	}
	layerHash := sha256.New()
	compressed, err := gzip.NewReader(io.TeeReader(response.Body, layerHash))
	if err != nil {
		return fmt.Errorf("open Trivy database gzip layer: %w", err)
	}
	defer func() { _ = compressed.Close() }()
	parent := filepath.Dir(updater.Directory)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return fmt.Errorf("create Trivy data parent: %w", err)
	}
	if err := os.Chmod(parent, 0700); err != nil {
		return fmt.Errorf("secure Trivy data parent: %w", err)
	}
	temporary, err := os.MkdirTemp(parent, ".trivy-update-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	if err := os.Chmod(temporary, 0700); err != nil {
		return err
	}
	if err := extractTrivyLayer(compressed, temporary); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, compressed); err != nil {
		return fmt.Errorf("finish reading Trivy database gzip layer: %w", err)
	}
	if hex.EncodeToString(layerHash.Sum(nil)) != digest {
		return errors.New("trivy database layer digest does not match its manifest")
	}
	if err := ValidateTrivyDatabase(temporary); err != nil {
		return fmt.Errorf("validate Trivy layer: %w", err)
	}
	previous := updater.Directory + ".previous"
	if _, err := os.Stat(previous); err == nil {
		return errors.New("previous Trivy database staging path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(updater.Directory); err == nil {
		if err := os.Rename(updater.Directory, previous); err != nil {
			return fmt.Errorf("stage previous Trivy database: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(temporary, updater.Directory); err != nil {
		if _, statErr := os.Stat(previous); statErr == nil {
			_ = os.Rename(previous, updater.Directory)
		}
		return fmt.Errorf("replace Trivy database: %w", err)
	}
	if err := writeNVDMarkerAtomic(filepath.Join(updater.Directory, ".last_updated"), updatedAt); err != nil {
		return fmt.Errorf("write Trivy freshness marker: %w", err)
	}
	if err := os.RemoveAll(previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove previous Trivy database: %w", err)
	}
	return nil
}

func expectedLayerDigest(address string) (string, error) {
	_, blobPath, found := strings.Cut(address, "/blobs/")
	if !found {
		return "", errors.New("trivy database layer has an invalid SHA-256 digest")
	}
	_, digest, found := strings.Cut(blobPath, ":")
	if !found || len(digest) != 64 {
		return "", errors.New("trivy database layer has an invalid SHA-256 digest")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", errors.New("trivy database layer has an invalid SHA-256 digest")
	}
	return digest, nil
}

func extractTrivyLayer(source io.Reader, directory string) error {
	archive := tar.NewReader(source)
	var total int64
	foundDB, foundMetadata := false, false
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read Trivy database archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		name := filepath.Base(filepath.Clean(header.Name))
		if name != "trivy.db" && name != "metadata.json" {
			continue
		}
		if header.Size <= 0 || header.Size > (2<<30)-total {
			return errors.New("trivy database archive has an invalid extracted size")
		}
		file, err := os.OpenFile(filepath.Join(directory, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		written, copyErr := io.CopyN(file, archive, header.Size)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil || written != header.Size {
			return errors.New("trivy database archive contains a short file")
		}
		total += written
		if name == "trivy.db" {
			foundDB = true
		} else {
			foundMetadata = true
		}
	}
	if !foundDB || !foundMetadata {
		return errors.New("trivy database archive is missing trivy.db or metadata.json")
	}
	return nil
}

func readTrivyNextUpdate(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	var metadata struct {
		NextUpdate json.RawMessage `json:"NextUpdate"`
	}
	if err := json.Unmarshal(data, &metadata); err != nil || len(metadata.NextUpdate) == 0 {
		return time.Time{}, errors.New("metadata.json has no valid NextUpdate")
	}
	var timestamp int64
	if err := json.Unmarshal(metadata.NextUpdate, &timestamp); err == nil {
		return time.Unix(timestamp, 0).UTC(), nil
	}
	var formatted string
	if err := json.Unmarshal(metadata.NextUpdate, &formatted); err == nil {
		if parsed, parseErr := time.Parse(time.RFC3339, formatted); parseErr == nil {
			return parsed.UTC(), nil
		}
	}
	text := strings.Trim(string(metadata.NextUpdate), "\"")
	if timestamp, err := strconv.ParseInt(text, 10, 64); err == nil {
		return time.Unix(timestamp, 0).UTC(), nil
	}
	return time.Time{}, errors.New("metadata.json has an invalid NextUpdate")
}
