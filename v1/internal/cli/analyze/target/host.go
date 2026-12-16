package target

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/provider"
)

type knownProvider struct {
	name, title  string
	host, suffix string
}

var knownProviders = []knownProvider{
	{name: provider.GitHub, title: "GitHub", host: "github.com", suffix: ".ghe.com"},
	{name: provider.GitLab, title: "GitLab", host: "gitlab.com"},
}

func (p knownProvider) ownsHost(host string) bool {
	return host == p.host || p.suffix != "" && strings.HasSuffix(host, p.suffix)
}

func ProviderOf(host string) (name string, exact bool) {
	host = strings.ToLower(host)
	for _, p := range knownProviders {
		if p.ownsHost(host) {
			return p.name, true
		}
	}
	var named []string
	for _, p := range knownProviders {
		if strings.Contains(host, p.name) {
			named = append(named, p.name)
		}
	}
	if len(named) == 1 {
		return named[0], false
	}
	return "", false
}

func DefaultHost(name string) string {
	for _, p := range knownProviders {
		if p.name == name {
			return p.host
		}
	}
	return ""
}

func Title(name string) string {
	for _, p := range knownProviders {
		if p.name == name {
			return p.title
		}
	}
	return name
}
