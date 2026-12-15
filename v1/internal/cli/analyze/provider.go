package analyze

import (
	"fmt"
	"strings"
)

const (
	providerGitHub = "github"
	providerGitLab = "gitlab"
)

func detectProvider(flag, source, host string, inFile func(string) bool) (string, error) {
	fromHost, exact := hostProvider(host)
	if flag != "" {
		p := strings.ToLower(flag)
		if p != providerGitHub && p != providerGitLab {
			return "", fmt.Errorf("%s must be github or gitlab (got %q)", source, flag)
		}
		if exact && fromHost != p {
			return "", fmt.Errorf("%s %s contradicts %s", source, p, host)
		}
		return p, nil
	}
	if fromHost != "" {
		return fromHost, nil
	}
	switch gh, gl := inFile(providerGitHub), inFile(providerGitLab); {
	case gh && !gl:
		return providerGitHub, nil
	case gl && !gh:
		return providerGitLab, nil
	}
	return "", fmt.Errorf("can't tell the provider of %s: pass --provider github or --provider gitlab", host)
}

func hostProvider(host string) (provider string, exact bool) {
	switch {
	case host == "github.com", strings.HasSuffix(host, ".ghe.com"):
		return providerGitHub, true
	case host == "gitlab.com":
		return providerGitLab, true
	}
	hasGitHub, hasGitLab := strings.Contains(host, providerGitHub), strings.Contains(host, providerGitLab)
	switch {
	case hasGitHub && !hasGitLab:
		return providerGitHub, false
	case hasGitLab && !hasGitHub:
		return providerGitLab, false
	}
	return "", false
}
