package fontassets

import "embed"

// FS contains the fonts used to render localized share images.
//
//go:embed fonts/NotoSans.ttf fonts/NotoSansArabic.ttf
var FS embed.FS
