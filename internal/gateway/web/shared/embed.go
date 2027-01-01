// Package shared embeds the design system used by the local and central UIs.
package shared

import _ "embed"

//go:embed tokens.css
var Tokens string

//go:embed ui.js
var UI string

//go:embed usage.js
var UsageJS string

//go:embed usage.css
var UsageCSS string

//go:embed records.js
var RecordsJS string

//go:embed records.css
var RecordsCSS string

//go:embed pelican.js
var PelicanJS string

//go:embed pelican.css
var PelicanCSS string

//go:embed console.css
var ConsoleCSS string

//go:embed archivo-latin.woff2
var ArchivoFont []byte

//go:embed resets.css
var ResetsCSS string

//go:embed resets.js
var ResetsJS string

//go:embed appearance.css
var AppearanceCSS string

//go:embed appearance.js
var AppearanceJS string

//go:embed relay-heading.woff2
var HeadingFont []byte

//go:embed relay-heading-OFL.txt
var HeadingLicense string
