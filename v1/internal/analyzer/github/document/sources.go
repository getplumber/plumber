package document

import "github.com/getplumber/plumber/v1/internal/analyzer/github/remotecode"

type Source struct {
	Commands []remotecode.Command `json:"commands"`
	Image    *SourceImage         `json:"image,omitempty"`
	Unread   []string             `json:"unread"`
}

type SourceImage struct {
	Uses   string `json:"uses"`
	Tag    string `json:"tag"`
	Digest string `json:"digest"`
	File   string `json:"file"`
	Line   int    `json:"line"`
}
