package templateengine

import (
	"embed"
	"html/template"
	"io/fs"
)

//go:embed layout/*.tmpl partial/*.tmpl partial/public/*.tmpl partial/account/*.tmpl partial/admin/*.tmpl page/*.tmpl admin/*.tmpl
var FS embed.FS

// Parse creates the single parsed template set used to render a page shell and
// its selected page content.
func Parse(source fs.FS, files []string, funcs template.FuncMap) (*template.Template, error) {
	page := template.New("page-render")
	if funcs != nil {
		page = page.Funcs(funcs)
	}
	return page.ParseFS(source, files...)
}
