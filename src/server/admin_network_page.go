package server

import (
	"html/template"
	"net/http"
	"strings"
)

var adminNetworkPageTemplate = template.Must(template.New("admin-network-page").Parse(`<section class="container container-lg stack" aria-labelledby="network-overview-title"><h2 id="network-overview-title">{{.Title}}</h2><p>{{.Description}}</p><dl><dt>{{.ListenAddressLabel}}</dt><dd>{{.Address}}</dd><dt>{{.PortLabel}}</dt><dd>{{.Port}}</dd><dt>{{.BaseURLLabel}}</dt><dd>{{.BaseURL}}</dd></dl><nav aria-label="{{.NavigationLabel}}"><ul class="hub-list"><li class="hub-item"><a class="hub-link" href="{{.URLDetectionPath}}">{{.URLDetectionLabel}}</a></li><li class="hub-item"><a class="hub-link" href="{{.TorPath}}">{{.TorLabel}}</a></li><li class="hub-item"><a class="hub-link" href="{{.I2PPath}}">{{.I2PLabel}}</a></li><li class="hub-item"><a class="hub-link" href="{{.GeoIPPath}}">{{.GeoIPLabel}}</a></li><li class="hub-item"><a class="hub-link" href="{{.BlocklistsPath}}">{{.BlocklistsLabel}}</a></li></ul></nav></section>`))

type adminNetworkPageData struct {
	Address            string
	Port               any
	BaseURL            string
	TorPath            string
	I2PPath            string
	GeoIPPath          string
	BlocklistsPath     string
	URLDetectionPath   string
	Title              string
	Description        string
	ListenAddressLabel string
	PortLabel          string
	BaseURLLabel       string
	NavigationLabel    string
	TorLabel           string
	I2PLabel           string
	GeoIPLabel         string
	BlocklistsLabel    string
	URLDetectionLabel  string
}

func (s *Server) handleAdminNetworkPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	labels := serverAdminLabels(r, "admin.network_overview", "title", "description", "listen_address", "port", "base_url", "navigation", "tor", "i2p", "geoip", "blocklists")
	data := adminNetworkPageData{
		Title: labels["title"], Description: labels["description"],
		ListenAddressLabel: labels["listen_address"], PortLabel: labels["port"], BaseURLLabel: labels["base_url"],
		NavigationLabel: labels["navigation"], TorLabel: labels["tor"], I2PLabel: labels["i2p"],
		GeoIPLabel: labels["geoip"], BlocklistsLabel: labels["blocklists"],
		URLDetectionLabel: serverAdminText(r, "admin.url_detection.title"),
	}
	s.configMu.RLock()
	configuration := s.Config
	if configuration != nil {
		data.Address = configuration.Server.Address
		data.Port = configuration.Server.Port
		data.BaseURL = configuration.Server.BaseURL
	}
	s.configMu.RUnlock()
	if data.Address == "" {
		data.Address = "[::]"
	}
	root := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(configuration))
	data.TorPath = root + "/network/tor"
	data.URLDetectionPath = root + "/url"
	data.I2PPath = root + "/network/i2p"
	data.GeoIPPath = root + "/network/geoip"
	data.BlocklistsPath = root + "/network/blocklists"
	var content strings.Builder
	if err := adminNetworkPageTemplate.Execute(&content, data); err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	if s.AdminHandler == nil {
		http.Error(w, catalog.T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.legacy.network_section", nil), catalog.T("admin.network_overview.description", nil), content.String())
}
