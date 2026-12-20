package server

import (
	"fmt"
	"net/http"
	"strconv"
)

func (s *Server) handleAccentCSS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.configMu.RLock()
	accent := s.Config.Web.UI.Accent
	s.configMu.RUnlock()
	dark, light, ok := deriveAccentColors(accent)
	if !ok {
		http.NotFound(w, r)
		return
	}
	css := fmt.Sprintf(":root,:root[data-theme=dark],:root:not([data-theme]){--color-primary:%s;--color-primary-bg:%s;--accent:%s;--accent-fg:%s;--accent-subtle:%s}\n:root[data-theme=light]{--color-primary:%s;--color-primary-bg:%s;--accent:%s;--accent-fg:%s;--accent-subtle:%s}\n@media(prefers-color-scheme:light){:root:not([data-theme=dark]){--color-primary:%s;--color-primary-bg:%s;--accent:%s;--accent-fg:%s;--accent-subtle:%s}}\n", dark.hex, dark.rgba, dark.hex, dark.hex, dark.rgba, light.hex, light.rgba, light.hex, light.hex, light.rgba, light.hex, light.rgba, light.hex, light.hex, light.rgba)
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(css))
	}
}

type accentColor struct {
	r, g, b float64
	hex     string
	rgba    string
}

func deriveAccentColors(value string) (accentColor, accentColor, bool) {
	if len(value) != 7 || value[0] != '#' {
		return accentColor{}, accentColor{}, false
	}
	rgb := [3]float64{}
	for i := range rgb {
		part, err := strconv.ParseUint(value[1+i*2:3+i*2], 16, 8)
		if err != nil {
			return accentColor{}, accentColor{}, false
		}
		rgb[i] = float64(part) / 255
	}
	h, l, sat := rgbToHSL(rgb[0], rgb[1], rgb[2])
	base := accentFromHSL(h, l, sat, .15)
	dark := base
	for contrastRatio(dark.rgb(), [3]float64{40.0 / 255, 42.0 / 255, 54.0 / 255}) < 4.5 && l < 1 {
		l += .01
		dark = accentFromHSL(h, l, sat, .15)
	}
	l = func() float64 { _, v, _ := rgbToHSL(rgb[0], rgb[1], rgb[2]); return v }()
	light := accentFromHSL(h, l, sat, .12)
	for contrastRatio(light.rgb(), [3]float64{1, 1, 1}) < 4.5 && l > 0 {
		l -= .01
		light = accentFromHSL(h, l, sat, .12)
	}
	return dark, light, true
}

func (c accentColor) rgb() [3]float64 { return [3]float64{c.r, c.g, c.b} }

func accentFromHSL(h, l, s, alpha float64) accentColor {
	r, g, b := hslToRGB(h, l, s)
	red, green, blue := int(r*255+.5), int(g*255+.5), int(b*255+.5)
	return accentColor{r: float64(red) / 255, g: float64(green) / 255, b: float64(blue) / 255, hex: fmt.Sprintf("#%02x%02x%02x", red, green, blue), rgba: fmt.Sprintf("rgba(%d, %d, %d, %.2f)", red, green, blue, alpha)}
}

func rgbToHSL(r, g, b float64) (float64, float64, float64) {
	max, min := max(r, g, b), min(r, g, b)
	delta, lightness := max-min, (max+min)/2
	if delta == 0 {
		return 0, lightness, 0
	}
	saturation := delta / (1 - abs(2*lightness-1))
	hue := 0.0
	switch max {
	case r:
		hue = (g - b) / delta
		if g < b {
			hue += 6
		}
	case g:
		hue = (b-r)/delta + 2
	default:
		hue = (r-g)/delta + 4
	}
	return hue / 6, lightness, saturation
}

func hslToRGB(h, l, s float64) (float64, float64, float64) {
	if s == 0 {
		return l, l, l
	}
	q := l * (1 + s)
	if l >= .5 {
		q = l + s - l*s
	}
	p := 2*l - q
	channel := func(t float64) float64 {
		if t < 0 {
			t++
		}
		if t > 1 {
			t--
		}
		switch {
		case t < 1.0/6:
			return p + (q-p)*6*t
		case t < .5:
			return q
		case t < 2.0/3:
			return p + (q-p)*(2.0/3-t)*6
		default:
			return p
		}
	}
	return channel(h + 1.0/3), channel(h), channel(h - 1.0/3)
}

func contrastRatio(a, b [3]float64) float64 {
	luminance := func(rgb [3]float64) float64 {
		linear := func(v float64) float64 {
			if v <= .04045 {
				return v / 12.92
			}
			return ((v + .055) / 1.055) * ((v + .055) / 1.055) * ((v + .055) / 1.055)
		}
		return .2126*linear(rgb[0]) + .7152*linear(rgb[1]) + .0722*linear(rgb[2])
	}
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + .05) / (lb + .05)
}

func abs(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}
