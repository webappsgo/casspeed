package banner

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/common/output"
)

type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionAddress    string
	I2PAddress      string
	SMTPAddress     string
	SetupToken      string
	SetupURL        string
	ForceColor      *bool
	Lang            string
}

func PrintServerStartupBanner(info ServerBannerInfo) {
	plain := output.UsePlainBanner()
	fmt.Print(renderServerStartupBanner(info, terminalColumns(), plain, output.EmojiEnabled(), output.ColorEnabled(info.ForceColor)))
}

func RenderServerStartupBanner(info ServerBannerInfo, columns int, plain bool) string {
	if os.Getenv("TERM") == "dumb" || os.Getenv("NO_COLOR") != "" {
		plain = true
	}
	return renderServerStartupBanner(info, columns, plain, !plain, false)
}

func renderServerStartupBanner(info ServerBannerInfo, columns int, plain, emojis, colors bool) string {
	if columns < 1 {
		columns = 80
	}
	catalog, _ := i18n.Resolve(info.Lang)
	text := func(key, fallback string) string {
		if catalog == nil {
			return fallback
		}
		value := catalog.T(key, nil)
		if value == key {
			return fallback
		}
		return value
	}
	appName := info.AppName
	if appName == "" {
		appName = "Server"
	}
	var output strings.Builder
	switch {
	case plain:
		fmt.Fprintf(&output, "%s v%s\nMode: %s\n", appName, info.Version, info.AppMode)
		if info.SetupToken != "" && len(info.URLs) > 0 {
			fmt.Fprintf(&output, "URL: %s\n", originOf(info.URLs[0]))
		}
		for _, address := range info.URLs {
			fmt.Fprintf(&output, "Listening: %s\n", address)
		}
		if info.StartupDatetime != "" {
			fmt.Fprintf(&output, "Started: %s\n", info.StartupDatetime)
		}
	case columns >= 80:
		rocket, radio := "🚀", "📡"
		if !emojis {
			rocket, radio = "[APP]", "[URL]"
		}
		lock := modeIcon(info.AppMode, emojis)
		fmt.Fprintf(&output, "╭──────────────────────────────────────────────────────────────╮\n│  %s %-56s │\n├──────────────────────────────────────────────────────────────┤\n", rocket, appName+" · "+info.Version)
		fmt.Fprintf(&output, "│  %s %-56s │\n├──────────────────────────────────────────────────────────────┤\n", lock, text("cli.running_in_mode_label", "Running in mode")+": "+info.AppMode)
		for _, detail := range networkDetails(info, emojis) {
			fmt.Fprintf(&output, "│  %-60s │\n", detail)
		}
		for _, address := range info.URLs {
			fmt.Fprintf(&output, "│  %s %-56s │\n", radio, "Listening on "+address)
		}
		fmt.Fprintf(&output, "├──────────────────────────────────────────────────────────────┤\n")
		writeExtras(&output, info, text, emojis, true)
		fmt.Fprintf(&output, "╰──────────────────────────────────────────────────────────────╯\n")
	case columns >= 60:
		rocket, radio := "🚀", "📡"
		if !emojis {
			rocket, radio = "[APP]", "[URL]"
		}
		lock := modeIcon(info.AppMode, emojis)
		fmt.Fprintf(&output, "%s %s v%s\n%s %s: %s\n", rocket, appName, info.Version, lock, text("cli.running_in_mode_label", "Running in mode"), info.AppMode)
		for _, detail := range networkDetails(info, emojis) {
			fmt.Fprintf(&output, "%s\n", detail)
		}
		for _, address := range info.URLs {
			fmt.Fprintf(&output, "%s Listening on %s\n", radio, address)
		}
		writeExtras(&output, info, text, emojis, false)
	case columns >= 40:
		fmt.Fprintf(&output, "%s %s\n", appName, info.Version)
		fmt.Fprintln(&output, info.AppMode)
		for _, address := range info.URLs {
			fmt.Fprintln(&output, hostPort(address))
		}
		if info.SetupToken != "" {
			fmt.Fprintln(&output, "SETUP REQUIRED")
		}
	default:
		if len(info.URLs) > 0 {
			if info.SetupToken != "" {
				fmt.Fprintf(&output, "%s :%s [SETUP]\n", appName, portOnly(info.URLs[0]))
			} else {
				fmt.Fprintf(&output, "%s :%s\n", appName, portOnly(info.URLs[0]))
			}
		} else {
			fmt.Fprintln(&output, appName)
		}
	}
	if info.SetupToken != "" {
		if info.SetupURL != "" && (plain || columns >= 60) {
			fmt.Fprintf(&output, "Setup URL: %s\n", info.SetupURL)
		}
		fmt.Fprintf(&output, "Setup Token: %s\n", info.SetupToken)
	}
	result := output.String()
	if colors && result != "" {
		return "\x1b[36m" + result + "\x1b[0m"
	}
	return result
}

func writeExtras(output *strings.Builder, info ServerBannerInfo, text func(string, string) string, emojis, bordered bool) {
	extras := []struct{ key, fallback, value, icon string }{
		{"cli.banner_started_label", "Server started on", info.StartupDatetime, "✅"},
		{"cli.banner_onion_label", "Tor", info.OnionAddress, "🧅"},
		{"cli.banner_i2p_label", "I2P", info.I2PAddress, "🔗"},
		{"cli.banner_smtp_label", "SMTP", info.SMTPAddress, "📧"},
	}
	for _, extra := range extras {
		if extra.value != "" {
			label := text(extra.key, extra.fallback) + ":"
			if emojis {
				label = extra.icon + " " + label
			}
			if bordered {
				fmt.Fprintf(output, "│  %-18s %s\n", label, extra.value)
			} else {
				fmt.Fprintf(output, "%s %s\n", label, extra.value)
			}
		}
	}
}

func modeIcon(mode string, emojis bool) string {
	if !emojis {
		if strings.HasPrefix(strings.ToLower(mode), "development") {
			return "[DEV]"
		}
		return "[PROD]"
	}
	icon := "🔒"
	if strings.HasPrefix(strings.ToLower(mode), "development") {
		icon = "🔧"
	}
	if strings.Contains(strings.ToLower(mode), "debugging") {
		icon += " 🐛"
	}
	return icon
}

func networkDetails(info ServerBannerInfo, emojis bool) []string {
	details := make([]string, 0, len(info.URLs)*2)
	for _, address := range info.URLs {
		parsed, err := url.Parse(address)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		host := parsed.Hostname()
		if ip := net.ParseIP(host); ip != nil {
			label, icon := "IPv4", "🌐"
			if ip.To4() == nil {
				label, icon = "IPv6", "🌍"
			}
			if !emojis {
				icon = ""
			}
			details = append(details, strings.TrimSpace(icon+" "+label+": "+address))
		}
		if strings.HasPrefix(strings.ToLower(info.AppMode), "development") || info.SetupToken != "" {
			label, icon := "HTTP", "🌐"
			if strings.EqualFold(parsed.Scheme, "https") {
				label, icon = "HTTPS", "🔐"
			}
			if !emojis {
				icon = ""
			}
			details = append(details, strings.TrimSpace(icon+" "+label+": "+address))
		}
	}
	return details
}

func originOf(address string) string {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return address
	}
	return parsed.Scheme + "://" + parsed.Host
}

func hostPort(address string) string {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" {
		return address
	}
	port := parsed.Port()
	if port == "" {
		port = portOnly(address)
	}
	return net.JoinHostPort(parsed.Hostname(), port)
}

func terminalColumns() int {
	columns, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS")))
	if err != nil || columns < 1 {
		return 80
	}
	return columns
}

func portOnly(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return ""
	}
	if port := parsed.Port(); port != "" {
		return port
	}
	if parsed.Scheme == "https" {
		return "443"
	}
	return "80"
}
