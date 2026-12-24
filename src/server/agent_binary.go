package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAgentBinaryDownload(w http.ResponseWriter, r *http.Request) {
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || identity.Scope != "agent" || identity.AgentID == "" {
		s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
		return
	}
	operatingSystem := chi.URLParam(r, "os")
	architecture := chi.URLParam(r, "arch")
	if !validAgentBinaryPlatform(operatingSystem, architecture) {
		http.NotFound(w, r)
		return
	}
	filename := "casspeed-agent-" + operatingSystem + "-" + architecture
	if operatingSystem == "windows" {
		filename += ".exe"
	}
	directory := filepath.Join(s.DataDir, "agent")
	catalog := s.readBinaryVersionCatalog(directory, "casspeed-agent-")
	platform := operatingSystem + "-" + architecture
	version, ok := catalog[platform]
	if !ok {
		http.NotFound(w, r)
		return
	}
	file, err := os.Open(filepath.Join(directory, filename))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if s.Logger != nil && s.Logger.Audit != nil {
		entry, _ := json.Marshal(map[string]string{
			"event": "agent.update_started", "agent_id": identity.AgentID,
			"platform": platform, "version": version["version"],
		})
		s.Logger.Audit.Printf("%s\n", entry)
	}
	http.ServeContent(w, r, filename, info.ModTime(), file)
}

func validAgentBinaryPlatform(operatingSystem, architecture string) bool {
	validOS := strings.Contains(" linux darwin windows freebsd ", " "+operatingSystem+" ")
	validArch := strings.Contains(" amd64 arm64 ", " "+architecture+" ")
	return validOS && validArch
}
