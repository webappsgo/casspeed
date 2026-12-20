package server

import (
	"bytes"
	"html/template"
	"net/http"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	templateengine "github.com/casapps/casspeed/src/server/template"
)

func executePageTemplate(w http.ResponseWriter, r *http.Request, page string, data publicPageTemplateData) error {
	layout := "public"
	requestPath := requestRoutePath(r)
	if strings.HasPrefix(requestPath, "/users/") || requestPath == "/users" || strings.HasPrefix(requestPath, "/orgs/") || requestPath == "/orgs" {
		layout = "account"
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		return err
	}
	files := []string{
		"template/layout/base.tmpl",
		"template/layout/" + layout + ".tmpl",
		"template/partial/*.tmpl",
		"template/partial/public/*.tmpl",
		"template/partial/account/*.tmpl",
		"template/" + page,
	}
	parsed, err := templateengine.Parse(templateFS, files, template.FuncMap{
		"t": func(key string) string { return catalog.T("home."+key, nil) },
	})
	if err != nil {
		return err
	}
	var rendered bytes.Buffer
	if err := parsed.ExecuteTemplate(&rendered, "base", data); err != nil {
		return err
	}
	_, err = w.Write(rendered.Bytes())
	return err
}
