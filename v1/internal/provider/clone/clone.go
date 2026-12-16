package clone

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

type Repo struct {
	Dir string
}

func Basic(user, token string) string {
	return "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
}

func Sparse(ctx context.Context, log zerolog.Logger, url, commit, authHeader string, patterns []string) (*Repo, error) {
	dir, err := os.MkdirTemp("", "plumber-clone-")
	if err != nil {
		return nil, err
	}
	env := append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0="+authHeader,
	)
	git := func(args ...string) error {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = env
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
		}
		return nil
	}
	start := time.Now()
	steps := [][]string{
		{"init", "-q"},
		{"remote", "add", "origin", url},
		{"fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit},
		append([]string{"sparse-checkout", "set", "--no-cone"}, patterns...),
		{"checkout", "-q", "FETCH_HEAD"},
	}
	for _, s := range steps {
		if err := git(s...); err != nil {
			return nil, errorsJoin(err, os.RemoveAll(dir))
		}
	}
	log.Info().Str("commit", commit).Dur("took", time.Since(start)).Msg("partial clone")
	return &Repo{Dir: dir}, nil
}

func errorsJoin(err, cleanup error) error {
	if cleanup != nil {
		return fmt.Errorf("%w (and the clone wasn't removed: %v)", err, cleanup)
	}
	return err
}

func (r *Repo) Close() error {
	if r == nil {
		return nil
	}
	return os.RemoveAll(r.Dir)
}
