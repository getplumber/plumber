package gitlab

import (
	"context"
	"io/fs"
	"sync"
	"testing/fstest"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/provider/gogit"
)

func (c *Client) filesGoGit(ctx context.Context, gl *gitlab.Client, sha, tok string, patterns []string) (fs.FS, error) {
	paths, err := gogit.Tree(ctx, c.log, c.URL+"/"+c.path+".git", sha, "oauth2", tok)
	if err != nil {
		return nil, err
	}
	want := gogit.Match(paths, patterns)
	start := time.Now()
	files := fstest.MapFS{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error
	sem := make(chan struct{}, 8)
	for _, p := range want {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			raw, _, err := gl.RepositoryFiles.GetRawFile(c.path, p, &gitlab.GetRawFileOptions{Ref: new(sha)}, gitlab.WithContext(ctx))
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				firstErr = err
				return
			}
			files[p] = &fstest.MapFile{Data: raw}
		})
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	c.log.Info().Dur("took", time.Since(start)).Int("files", len(files)).Msg("files through REST")
	return files, nil
}
