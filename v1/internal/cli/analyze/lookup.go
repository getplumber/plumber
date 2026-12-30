package analyze

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/cli/analyze/target"
	"github.com/getplumber/plumber/v1/internal/git"
	textreport "github.com/getplumber/plumber/v1/internal/output/text"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

type remote struct {
	provider string
	target   target.Target
	ref      string
}

func lookup(ctx context.Context, args []string, ref, flag string, inFile func(string) bool) (remote, error) {
	if flag != "" && target.DefaultHost(flag) == "" {
		return remote{}, fmt.Errorf("--provider is github or gitlab (got %q)", flag)
	}
	r := remote{provider: flag, ref: ref}
	if len(args) == 0 {
		dir, err := os.Getwd()
		if err != nil {
			return remote{}, fmt.Errorf("no target given, and the working directory can't be read: %w", err)
		}
		var head string
		r.target, head, err = target.Origin(ctx, dir)
		if err != nil {
			return remote{}, err
		}
		r.ref = cmp.Or(ref, head)
		err = r.settle(inFile)
		return r, err
	}
	t, err := target.Parse(args[0], "")
	if err == nil {
		r.target = t
		err = r.settle(inFile)
		return r, err
	}
	if r.provider == "" {
		r.provider = fromFile(inFile)
	}
	if r.provider == "" {
		if _, pathErr := target.Parse(args[0], target.DefaultHost(provider.GitHub)); pathErr != nil {
			return remote{}, pathErr
		}
		return remote{}, fmt.Errorf("%s names no host: give --provider github or --provider gitlab", args[0])
	}
	r.target, err = target.Parse(args[0], target.DefaultHost(r.provider))
	return r, err
}

func (r *remote) settle(inFile func(string) bool) error {
	byHost, exact := target.ProviderOf(r.target.Host)
	switch {
	case r.provider != "" && exact && byHost != r.provider:
		return fmt.Errorf("%s is a %s host: drop --provider %s", r.target.Host, target.Title(byHost), r.provider)
	case r.provider != "":
		return nil
	case byHost != "":
		r.provider = byHost
		return nil
	}
	if r.provider = fromFile(inFile); r.provider == "" {
		return fmt.Errorf("can't tell whether %s is GitHub or GitLab: give --provider github or --provider gitlab", r.target.Host)
	}
	return nil
}

func fromFile(inFile func(string) bool) string {
	var found []string
	for _, p := range []string{provider.GitHub, provider.GitLab} {
		if inFile(p) {
			found = append(found, p)
		}
	}
	if len(found) == 1 {
		return found[0]
	}
	return ""
}

func (r *remote) String() string {
	if r.ref == "" {
		return r.target.Path
	}
	return r.target.Path + " @ " + textreport.ShortRef(r.ref)
}

func (r *remote) open(log zerolog.Logger) (provider.Provider, error) {
	if r.provider == provider.GitHub {
		return github.New(log, r.target.Host, r.target.Path, r.ref)
	}
	return gitlab.New(log, r.target.Host, r.target.Path, r.ref)
}

func offlineRoot(ctx context.Context) (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("--offline can't read the working directory: %w", err)
	}
	repo, err := git.Open(ctx, dir)
	if errors.Is(err, git.ErrNotClone) || errors.Is(err, git.ErrNoGit) {
		return dir, nil
	}
	if err != nil {
		return "", err
	}
	return repo.Root(), nil
}

func offlineUsage(args []string, ref, providerFlag string) error {
	var given []string
	if len(args) > 0 {
		given = append(given, "a target")
	}
	if ref != "" {
		given = append(given, "--ref")
	}
	if providerFlag != "" {
		given = append(given, "--provider")
	}
	if len(given) == 0 {
		return nil
	}
	return fmt.Errorf("--offline reads the files of the working directory, with no provider: drop %s", joinAnd(given))
}

func joinAnd(items []string) string {
	if len(items) == 1 {
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}
