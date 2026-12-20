package httputil

import (
	stdhtml "html"
	"strconv"
	"strings"
	"unicode"

	xhtml "golang.org/x/net/html"
)

// HTML2TextConverter renders a server page as readable text for non-interactive HTTP clients.
func HTML2TextConverter(source string, width int) string {
	if width < 20 {
		width = 80
	}
	document, err := xhtml.Parse(strings.NewReader(source))
	if err != nil {
		return strings.TrimSpace(stdhtml.UnescapeString(stripHTMLTags(source)))
	}
	var output strings.Builder
	convertHTMLNode(&output, document, width, 0)
	return strings.TrimSpace(collapseBlankLines(output.String())) + "\n"
}

func convertHTMLNode(output *strings.Builder, node *xhtml.Node, width, indent int) {
	if node.Type == xhtml.TextNode {
		text := normalizeHTMLText(node.Data)
		if text != "" {
			output.WriteString(text)
		}
		return
	}
	if node.Type != xhtml.ElementNode && node.Type != xhtml.DocumentNode {
		return
	}
	switch node.Data {
	case "script", "style", "head", "svg", "noscript", "template", "button", "input", "select", "option", "textarea":
		return
	case "a":
		label := inlineHTMLText(node)
		if href := htmlAttribute(node, "href"); href != "" {
			output.WriteString(label + " [" + href + "]")
		} else {
			output.WriteString(label)
		}
	case "img":
		if alt := htmlAttribute(node, "alt"); alt != "" {
			output.WriteString("[" + alt + "]")
		}
	case "h1":
		text := strings.ToUpper(inlineHTMLText(node))
		line := strings.Repeat("═", min(width, 80))
		output.WriteString("\n" + line + "\n" + centerHTMLText(text, width) + "\n" + line + "\n\n")
	case "h2":
		output.WriteString("\n─── " + inlineHTMLText(node) + " ───\n\n")
	case "h3", "h4", "h5", "h6":
		output.WriteString("\n► " + inlineHTMLText(node) + "\n\n")
	case "p":
		writeWrapped(output, inlineHTMLText(node), width, indent)
		output.WriteString("\n\n")
	case "pre":
		for _, line := range strings.Split(nodeTextContent(node), "\n") {
			output.WriteString(strings.Repeat(" ", indent) + "    " + strings.TrimRight(line, " \t") + "\n")
		}
		output.WriteString("\n")
	case "ul", "ol":
		index := 0
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type != xhtml.ElementNode || child.Data != "li" {
				continue
			}
			index++
			prefix := "• "
			if node.Data == "ol" {
				prefix = strconv.Itoa(index) + ". "
			}
			writeWrapped(output, prefix+inlineHTMLText(child), width, indent)
		}
		output.WriteString("\n")
	case "table":
		for _, cells := range htmlTableRows(node) {
			output.WriteString(strings.Join(cells, " | ") + "\n")
		}
		output.WriteString("\n")
	case "br", "hr":
		output.WriteString("\n")
	default:
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			convertHTMLNode(output, child, width, indent)
		}
		if node.Data == "div" || node.Data == "section" || node.Data == "article" || node.Data == "main" || node.Data == "header" || node.Data == "footer" || node.Data == "nav" || node.Data == "form" || node.Data == "fieldset" || node.Data == "details" || node.Data == "summary" {
			output.WriteString("\n")
		}
	}
}

func htmlTableRows(node *xhtml.Node) [][]string {
	var rows [][]string
	var collect func(*xhtml.Node)
	collect = func(current *xhtml.Node) {
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == xhtml.ElementNode && child.Data == "tr" {
				cells := make([]string, 0)
				for cell := child.FirstChild; cell != nil; cell = cell.NextSibling {
					if cell.Type == xhtml.ElementNode && (cell.Data == "td" || cell.Data == "th") {
						cells = append(cells, inlineHTMLText(cell))
					}
				}
				if len(cells) > 0 {
					rows = append(rows, cells)
				}
				continue
			}
			if child.Type == xhtml.ElementNode && (child.Data == "thead" || child.Data == "tbody" || child.Data == "tfoot") {
				collect(child)
			}
		}
	}
	collect(node)
	return rows
}

func inlineHTMLText(node *xhtml.Node) string {
	var output strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == xhtml.ElementNode {
			switch child.Data {
			case "br":
				output.WriteByte(' ')
			case "script", "style", "svg", "noscript", "template":
				continue
			case "a":
				label := inlineHTMLText(child)
				if href := htmlAttribute(child, "href"); href != "" {
					output.WriteString(label + " [" + href + "]")
				} else {
					output.WriteString(label)
				}
			case "code":
				output.WriteString("`" + inlineHTMLText(child) + "`")
			case "strong", "b":
				output.WriteString("*" + inlineHTMLText(child) + "*")
			case "em", "i":
				output.WriteString("_" + inlineHTMLText(child) + "_")
			default:
				output.WriteString(inlineHTMLText(child))
			}
		} else if child.Type == xhtml.TextNode {
			output.WriteString(child.Data)
		}
	}
	return normalizeHTMLText(output.String())
}

func writeWrapped(output *strings.Builder, value string, width, indent int) {
	available := width - indent
	if available < 20 {
		available = 20
	}
	words := strings.Fields(value)
	line := strings.Repeat(" ", indent)
	for _, word := range words {
		if len(strings.TrimSpace(line)) > 0 && len([]rune(line))+len([]rune(word))+1 > available {
			output.WriteString(strings.TrimRight(line, " ") + "\n")
			line = strings.Repeat(" ", indent)
		}
		if strings.TrimSpace(line) != "" {
			line += " "
		}
		line += word
	}
	if strings.TrimSpace(line) != "" {
		output.WriteString(line + "\n")
	}
}

func centerHTMLText(value string, width int) string {
	length := len([]rune(value))
	if length >= width {
		return value
	}
	return strings.Repeat(" ", (width-length)/2) + value
}

func nodeTextContent(node *xhtml.Node) string {
	var text strings.Builder
	var walk func(*xhtml.Node)
	walk = func(current *xhtml.Node) {
		if current.Type == xhtml.TextNode {
			text.WriteString(current.Data)
			return
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return normalizeHTMLText(text.String())
}

func htmlAttribute(node *xhtml.Node, name string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return strings.TrimSpace(attribute.Val)
		}
	}
	return ""
}

func normalizeHTMLText(value string) string {
	var output strings.Builder
	space := false
	for _, char := range strings.TrimSpace(value) {
		if unicode.IsSpace(char) {
			space = true
			continue
		}
		if space && output.Len() > 0 {
			output.WriteByte(' ')
		}
		space = false
		output.WriteRune(char)
	}
	return output.String()
}

func collapseBlankLines(value string) string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	result := make([]string, 0, len(lines))
	blanks := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			blanks++
			if blanks <= 2 {
				result = append(result, "")
			}
			continue
		}
		blanks = 0
		result = append(result, line)
	}
	return strings.Join(result, "\n")
}

func stripHTMLTags(value string) string {
	var output strings.Builder
	inTag := false
	for _, char := range value {
		switch char {
		case '<':
			inTag = true
		case '>':
			inTag = false
		case '\n', '\r', '\t':
			if !inTag {
				output.WriteByte(' ')
			}
		default:
			if !inTag {
				output.WriteRune(char)
			}
		}
	}
	return output.String()
}
