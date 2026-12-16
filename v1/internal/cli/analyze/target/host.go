package target

import (
	"fmt"
	"strings"
)

type knownProvider struct {
	name, title  string
	host, suffix string
}

var knownProviders = []knownProvider{
	{name: "github", title: "GitHub", host: "github.com", suffix: ".ghe.com"},
	{name: "gitlab", title: "GitLab", host: "gitlab.com"},
}

func (p knownProvider) ownsHost(host string) bool {
	return host == p.host || p.suffix != "" && strings.HasSuffix(host, p.suffix)
}

func CheckHost(provider, host string) error {
	for _, other := range knownProviders {
		if other.name != provider && other.ownsHost(host) {
			return fmt.Errorf("%s is a %s host: run plumber analyze %s", host, other.title, other.name)
		}
	}
	return nil
}
