package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	outputprefs "github.com/casapps/casspeed/src/common/output"
	"golang.org/x/term"
)

func printAgentBanner(w io.Writer, name, version, mode, server, hostname string, tags []string, forceColor *bool, languages ...string) error {
	language := agentLanguage("")
	if len(languages) > 0 {
		language = languages[0]
	}
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || width <= 0 {
		width = 80
	}
	emojis := outputprefs.EmojiEnabled()
	colors := outputprefs.ColorEnabled(forceColor)
	title := agentText(language, "agent.banner.title", map[string]string{"name": name, "version": version})
	modeText := agentText(language, "agent.banner.mode", map[string]string{"mode": mode})
	serverText := agentText(language, "agent.banner.server", map[string]string{"server": server})
	hostnameText := agentText(language, "agent.banner.hostname", map[string]string{"hostname": hostname})
	tagsText := agentText(language, "agent.banner.tags", map[string]string{"tags": strings.Join(tags, ", ")})
	connectedText := agentText(language, "agent.banner.connected", nil)
	plainConnectedText := agentText(language, "agent.banner.plain_connected", nil)
	if !emojis {
		for _, line := range []string{title, modeText, serverText, hostnameText, tagsText, plainConnectedText} {
			for _, part := range wrapBanner(line, width) {
				if _, err := fmt.Fprintln(w, part); err != nil {
					return err
				}
			}
		}
		return nil
	}
	accent := ""
	reset := ""
	if colors {
		accent = "\033[36m"
		reset = "\033[0m"
	}
	if width < 40 {
		for _, part := range wrapBanner(title+" "+hostname+" → "+server, width) {
			if _, err := fmt.Fprintf(w, "%s%s%s\n", accent, part, reset); err != nil {
				return err
			}
		}
		return nil
	}
	if width < 60 {
		for _, line := range []string{title, hostname + " → " + server, connectedText} {
			for _, part := range wrapBanner(line, width) {
				if _, err := fmt.Fprintf(w, "%s%s%s\n", accent, part, reset); err != nil {
					return err
				}
			}
		}
		return nil
	}
	entries := []string{"🤖 " + title, "🔒 " + modeText, "📡 " + serverText, "🏷️  " + hostnameText, "🏷️  " + tagsText, "✅ " + connectedText}
	if width < 80 {
		for _, line := range entries {
			for _, part := range wrapBanner(line, width) {
				if _, err := fmt.Fprintln(w, part); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if width > 120 {
		width = 120
	}
	if _, err := fmt.Fprintln(w, "┌"+strings.Repeat("─", width-2)+"┐"); err != nil {
		return err
	}
	for _, entry := range entries {
		for _, part := range wrapBanner(entry, width-4) {
			padding := width - 4 - len([]rune(part))
			if padding < 0 {
				padding = 0
			}
			if _, err := fmt.Fprintf(w, "│  %s%s  │\n", part, strings.Repeat(" ", padding)); err != nil {
				return err
			}
		}
	}
	_, err = fmt.Fprintln(w, "└"+strings.Repeat("─", width-2)+"┘")
	return err
}

func wrapBanner(value string, width int) []string {
	if width < 1 {
		width = 1
	}
	runes := []rune(value)
	if len(runes) <= width {
		return []string{value}
	}
	var lines []string
	for len(runes) > width {
		lines = append(lines, string(runes[:width]))
		runes = runes[width:]
	}
	if len(runes) > 0 {
		lines = append(lines, string(runes))
	}
	return lines
}
