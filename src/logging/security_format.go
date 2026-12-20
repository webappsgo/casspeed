package logging

import (
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

type securityFormatWriter struct {
	writer io.Writer
	format string
}

func (w securityFormatWriter) Write(data []byte) (int, error) {
	lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	var output strings.Builder
	for _, line := range lines {
		if line == "" {
			continue
		}
		output.WriteString(formatSecurityLine(w.format, line))
		output.WriteByte('\n')
	}
	if _, err := io.WriteString(w.writer, output.String()); err != nil {
		return 0, err
	}
	return len(data), nil
}

func formatSecurityLine(format, line string) string {
	entry := map[string]any{}
	jsonLine := line
	if index := strings.IndexByte(line, '{'); index >= 0 {
		jsonLine = line[index:]
	}
	if err := json.Unmarshal([]byte(jsonLine), &entry); err != nil {
		entry = map[string]any{"event": "security.event", "message": line}
	}
	now := time.Now().UTC()
	if value, ok := entry["timestamp"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
			now = parsed.UTC()
		}
	}
	event, _ := entry["event"].(string)
	if event == "" {
		event = "security.event"
	}
	message := asciiLogText(securityEntryMessage(entry))
	switch format {
	case "json":
		encoded, err := json.Marshal(entry)
		if err == nil {
			return asciiLogText(string(encoded))
		}
		return `{"event":"security.event","message":"encoding failure"}`
	case "text":
		return now.Format(time.RFC3339) + " [SECURITY] " + event + " " + message
	case "syslog":
		hostname, err := os.Hostname()
		if err != nil || hostname == "" {
			hostname = "-"
		}
		return "<13>1 " + now.Format(time.RFC3339Nano) + " " + securityToken(hostname) + " casspeed - " + securityToken(event) + " - " + message
	case "cef":
		return "CEF:0|CasSpeed|CasSpeed|1|" + cefEscape(event) + "|" + cefEscape(event) + "|5|msg=" + cefEscape(message)
	default:
		return now.Format(time.RFC3339) + " [security] " + event + " " + message
	}
}

func securityEntryMessage(entry map[string]any) string {
	keys := make([]string, 0, len(entry))
	for key := range entry {
		if key != "event" && key != "timestamp" {
			keys = append(keys, key)
		}
	}
	for index := 0; index < len(keys); index++ {
		for next := index + 1; next < len(keys); next++ {
			if keys[next] < keys[index] {
				keys[index], keys[next] = keys[next], keys[index]
			}
		}
	}
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		value, err := json.Marshal(entry[key])
		if err != nil {
			continue
		}
		parts = append(parts, securityToken(key)+"="+strconv.QuoteToASCII(string(value)))
	}
	return strings.Join(parts, " ")
}

func securityToken(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	return strings.Map(func(character rune) rune {
		if character < 0x21 || character > 0x7e || strings.ContainsRune(`"\\=`, character) {
			return '_'
		}
		return character
	}, value)
}

func cefEscape(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "|", `\|`)
	value = strings.ReplaceAll(value, "=", `\=`)
	return strings.ReplaceAll(value, "\n", `\n`)
}

func securityFormatSink(format string, writers ...io.Writer) io.Writer {
	return securityFormatWriter{writer: io.MultiWriter(writers...), format: format}
}

func asciiLogText(value string) string {
	return strings.Map(func(character rune) rune {
		if character < 0x20 || character > 0x7e {
			return '?'
		}
		return character
	}, value)
}
