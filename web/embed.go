// Package web embeds the compiled Omniel single-page web UI into the binary.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distEmbed embed.FS

// DistFS returns the embedded production web bundle rooted at dist/.
func DistFS() (fs.FS, error) {
	return fs.Sub(distEmbed, "dist")
}
