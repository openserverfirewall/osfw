package configs

import "embed"

// Profiles embeds all built-in YAML profile presets so nlkfw ships as a single static binary.
//
//go:embed profiles/*.yaml
var Profiles embed.FS
