package httputil

import (
	"strings"
	"testing"

	xhtml "golang.org/x/net/html"
)

func TestHTML2TextConverterPreservesPageStructure(t *testing.T) {
	got := HTML2TextConverter(`<html><head><title>ignore</title></head><body><h1>Project</h1><p>Hello <strong>world</strong>. <a href="/help">Help</a></p><ul><li>One</li><li>Two</li></ul><script>alert(1)</script></body></html>`, 80)
	for _, want := range []string{"PROJECT", "Hello *world*.", "Help [/help]", "• One", "• Two"} {
		if !strings.Contains(got, want) {
			t.Errorf("formatted text %q does not contain %q", got, want)
		}
	}
	for _, unwanted := range []string{"ignore", "alert(1)", "<html>"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("formatted text unexpectedly contains %q: %s", unwanted, got)
		}
	}
}

func TestHTML2TextConverterWrapsLongParagraphs(t *testing.T) {
	got := HTML2TextConverter(`<p>one two three four five six seven eight nine ten eleven twelve</p>`, 24)
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if len([]rune(line)) > 24 {
			t.Errorf("line has %d runes, want at most 24: %q", len([]rune(line)), line)
		}
	}
}

func TestHTML2TextConverterRendersRemainingPageElements(t *testing.T) {
	html := `<main><h2>Section</h2><h3>Subsection</h3><h4>Detail</h4><p>line<br>break <code>value</code> <em>italic</em> <b>bold</b> <a>plain link</a></p><img alt="diagram"><ol><li>First</li><li>Second</li></ol><pre>first&#10;second</pre><table><tr><th>Name</th><th>Value</th></tr><tr><td>alpha</td><td>beta</td></tr></table><hr><button>hidden button</button><textarea>hidden input</textarea></main>`
	got := HTML2TextConverter(html, 60)
	for _, want := range []string{
		"─── Section ───", "► Subsection", "► Detail", "line break `value` _italic_ *bold* plain link",
		"[diagram]", "1. First", "2. Second", "first", "second", "Name | Value", "alpha | beta",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("converted page missing %q: %s", want, got)
		}
	}
	for _, hidden := range []string{"hidden button", "hidden input"} {
		if strings.Contains(got, hidden) {
			t.Errorf("converted page includes hidden form control %q", hidden)
		}
	}
}

func TestHTMLTextHelpersHandleWhitespaceAndAttributes(t *testing.T) {
	if got := normalizeHTMLText(" \tA\n  B \r C "); got != "A B C" {
		t.Fatalf("normalizeHTMLText() = %q", got)
	}
	if got := centerHTMLText("界", 5); got != "  界" {
		t.Fatalf("centerHTMLText() = %q", got)
	}
	if got := centerHTMLText("already wide", 4); got != "already wide" {
		t.Fatalf("centerHTMLText() truncated long text: %q", got)
	}
	node, err := xhtml.Parse(strings.NewReader(`<a href=" /docs ">label</a>`))
	if err != nil {
		t.Fatal(err)
	}
	anchor := findHTMLNode(node, "a")
	if anchor == nil || htmlAttribute(anchor, "href") != "/docs" || htmlAttribute(anchor, "missing") != "" {
		t.Fatal("htmlAttribute() did not return normalized values")
	}
	if got := nodeTextContent(anchor); got != "label" {
		t.Fatalf("nodeTextContent() = %q", got)
	}
	if got := collapseBlankLines("first\r\n\r\n\r\nsecond\n"); got != "first\n\n\nsecond\n" {
		t.Fatalf("collapseBlankLines() = %q", got)
	}
	if got := stripHTMLTags("one <tag>two</tag>\nthree"); got != "one two three" {
		t.Fatalf("stripHTMLTags() = %q", got)
	}
}

func findHTMLNode(node *xhtml.Node, name string) *xhtml.Node {
	if node.Type == xhtml.ElementNode && node.Data == name {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findHTMLNode(child, name); found != nil {
			return found
		}
	}
	return nil
}
