package server

import (
	"encoding/json"
	"html"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/swagger"
)

var llmsMarkdownLink = regexp.MustCompile(`\[([^\]]*)\]\(([^)]*)\)`)
var llmsInvalidSectionWarning sync.Once

func (s *Server) handleLLMS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(s.llmsDocument(r))
}

func (s *Server) llmsDocument(r *http.Request) []byte {
	name := strings.TrimSpace(s.Config.Server.Branding.Title)
	if name == "" {
		name = "CasSpeed"
	}
	description := strings.TrimSpace(s.Config.Server.Branding.Description)
	if description == "" {
		description = "A self-hosted, privacy-respecting internet speed testing service."
	}
	appURL := strings.TrimSuffix(BuildURL(r, "/"), "/")
	apiURL := appURL + s.Config.APIBasePath()
	readLimit := s.Config.Server.RateLimit.Read
	ratePerMinute := readLimit.Requests
	if readLimit.Window > 0 {
		ratePerMinute = readLimit.Requests * 60 / readLimit.Window
	}
	if ratePerMinute < 1 {
		ratePerMinute = 120
	}
	apiContact := llmsContact(s.Config.Server.Contact.General.Email)
	securityContact := llmsContact(s.Config.Server.Contact.Security.Email)
	operations := s.llmsOperations()

	var out strings.Builder
	out.WriteString("# " + llmsSafeText(name) + "\n> " + llmsSafeText(description) + "\n\n")
	out.WriteString("## API\nBase URL: " + apiURL + "\nAuthentication: " + llmsAuthentication(operations, apiURL) + "\n")
	out.WriteString("Rate limit: " + numberString(ratePerMinute) + " requests/minute\nMCP: " + appURL + "/mcp (Streamable HTTP; same Bearer token as the API)\n")

	if s.Config.Web.LLMS.IncludeEndpoints {
		out.WriteString("\n## Endpoints\n")
		for _, operation := range operations {
			out.WriteString("- " + operation.Method + " " + operation.Path + " - " + llmsSafeText(operation.Summary) + " (" + llmsSafeText(operation.Auth) + ")\n")
			if s.Config.Web.LLMS.IncludeSchemas {
				if len(operation.RequestBody) > 0 {
					if schema, err := json.Marshal(operation.RequestBody); err == nil {
						out.WriteString("  Request schema: `" + string(schema) + "`\n")
					}
				}
				if len(operation.Responses) > 0 {
					if schema, err := json.Marshal(operation.Responses); err == nil {
						out.WriteString("  Response schema: `" + string(schema) + "`\n")
					}
				}
			}
		}
	}

	out.WriteString("\n## Capabilities\n- Speed tests: download, upload, latency, jitter, and packet loss\n")
	if s.Config.Server.Users.Enabled {
		out.WriteString("- User accounts, authenticated history, API tokens, and account security\n")
	}
	if s.Config.Server.Tor.Expose {
		out.WriteString("- Tor hidden-service access\n")
	}
	if s.Config.Server.I2P.Enabled {
		out.WriteString("- I2P overlay access\n")
	}
	out.WriteString("- MCP Streamable HTTP API\n")
	out.WriteString("\n## Contact\nAPI issues: " + apiContact + "\nSecurity: " + securityContact + "\n")

	sections, skipped := validLLMSSections(s.Config.Web.LLMS.CustomSections)
	if skipped {
		llmsInvalidSectionWarning.Do(func() {
			log.Printf("llms.txt: one or more invalid custom sections were skipped")
		})
	}
	for _, section := range sections {
		out.WriteString("\n## " + llmsSafeText(section.Title) + "\n" + safeLLMSMarkdown(section.Content) + "\n")
	}
	return []byte(out.String())
}

func llmsAuthentication(operations []swagger.Operation, apiURL string) string {
	ownerRequired := false
	tokenRequired := false
	ownerTokenCreationAvailable := false
	for _, operation := range operations {
		switch operation.Auth {
		case "owner":
			ownerRequired = true
			if operation.Method == http.MethodPost && operation.Path == "/users/tokens" {
				ownerTokenCreationAvailable = true
			}
		case "token":
			tokenRequired = true
		}
	}
	if ownerRequired && ownerTokenCreationAvailable {
		return "owner Bearer token (create via POST " + apiURL + "/users/tokens)"
	}
	if ownerRequired {
		return "owner token"
	}
	if tokenRequired {
		return "Bearer token"
	}
	return "none"
}

func (s *Server) llmsOperations() []swagger.Operation {
	operations := swagger.SpecWithRoutes(s.openapiRouteInventory())
	adminPrefix := "/server/" + strings.Trim(s.Config.Server.AdminPath, "/")
	listed := make([]swagger.Operation, 0, len(operations))
	for _, operation := range operations {
		if operation.Internal || !operation.Listed || operation.OperatorOnly {
			continue
		}
		if operation.Path == adminPrefix || strings.HasPrefix(operation.Path, adminPrefix+"/") {
			continue
		}
		if operation.Auth == "" {
			operation.Auth = "see API contract"
		}
		listed = append(listed, operation)
	}
	return listed
}

func validLLMSSections(sections []config.LLMSCustomSection) ([]config.LLMSCustomSection, bool) {
	valid := make([]config.LLMSCustomSection, 0, min(len(sections), 10))
	skipped := false
	for _, section := range sections {
		title := strings.TrimSpace(section.Title)
		content := strings.TrimSpace(section.Content)
		if len(valid) == 10 || title == "" || utf8.RuneCountInString(title) > 80 || utf8.RuneCountInString(content) > 4096 {
			skipped = true
			continue
		}
		valid = append(valid, config.LLMSCustomSection{Title: title, Content: content})
	}
	return valid, skipped
}

func safeLLMSMarkdown(content string) string {
	content = strings.ToValidUTF8(content, "")
	content = llmsMarkdownLink.ReplaceAllStringFunc(content, func(link string) string {
		parts := llmsMarkdownLink.FindStringSubmatch(link)
		if len(parts) != 3 || !safeLLMSLink(parts[2]) {
			if len(parts) > 1 {
				return parts[1]
			}
			return ""
		}
		return "[" + parts[1] + "](" + parts[2] + ")"
	})
	return html.EscapeString(content)
}

func safeLLMSLink(target string) bool {
	parsed, err := url.Parse(strings.TrimSpace(target))
	if err != nil || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme != "" {
		return parsed.Scheme == "https" && parsed.Host != ""
	}
	return !strings.HasPrefix(target, "//") && (strings.HasPrefix(target, "/") || strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../"))
}

func llmsContact(email string) string {
	if strings.TrimSpace(email) == "" {
		return "Not configured"
	}
	return llmsSafeText(email)
}

func llmsSafeText(value string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(strings.TrimSpace(value))
}

func numberString(value int) string {
	return strconv.Itoa(value)
}
