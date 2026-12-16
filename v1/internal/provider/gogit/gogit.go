package gogit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	git "github.com/go-git/go-git/v6"
	"github.com/go-git/go-git/v6/config"
	"github.com/go-git/go-git/v6/plumbing"
	"github.com/go-git/go-git/v6/plumbing/client"
	"github.com/go-git/go-git/v6/plumbing/object"
	"github.com/go-git/go-git/v6/plumbing/protocol/packp"
	githttp "github.com/go-git/go-git/v6/plumbing/transport/http"
	"github.com/go-git/go-git/v6/storage/memory"
	"github.com/rs/zerolog"
)

func Tree(ctx context.Context, log zerolog.Logger, url, commit, user, token string) ([]string, error) {
	start := time.Now()
	r, err := git.Init(memory.NewStorage())
	if err != nil {
		return nil, err
	}
	if _, err := r.CreateRemote(&config.RemoteConfig{Name: "origin", URLs: []string{url}}); err != nil {
		return nil, err
	}
	err = r.FetchContext(ctx, &git.FetchOptions{
		RefSpecs:      []config.RefSpec{config.RefSpec(commit + ":refs/heads/plumber")},
		Depth:         1,
		Filter:        packp.FilterBlobNone(),
		Tags:          plumbing.NoTags,
		ClientOptions: []client.Option{client.WithHTTPAuth(&githttp.BasicAuth{Username: user, Password: token})},
	})
	if err != nil {
		return nil, fmt.Errorf("go-git fetch %s: %w", commit, err)
	}
	fetched := time.Since(start)
	c, err := r.CommitObject(plumbing.NewHash(commit))
	if err != nil {
		return nil, err
	}
	t, err := c.Tree()
	if err != nil {
		return nil, err
	}
	var paths []string
	w := object.NewTreeWalker(t, true, nil)
	defer w.Close()
	for {
		name, e, err := w.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if e.Mode.IsFile() {
			paths = append(paths, name)
		}
	}
	log.Info().Dur("fetch", fetched).Dur("total", time.Since(start)).Int("files", len(paths)).Msg("go-git tree")
	return paths, nil
}

func Match(paths, patterns []string) []string {
	var out []string
	for _, p := range paths {
		for _, pat := range patterns {
			if matches(pat, p) {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

func matches(pat, p string) bool {
	if rest, ok := strings.CutPrefix(pat, "**/"); ok {
		ok, _ := path.Match(rest, path.Base(p))
		return ok
	}
	ok, _ := path.Match(strings.TrimPrefix(pat, "/"), p)
	return ok
}
