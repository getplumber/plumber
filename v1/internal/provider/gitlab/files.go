package gitlab

import (
	"context"
	"fmt"
	"io/fs"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/provider/tree"
)

func (*Client) Name() string { return "gitlab" }

func (c *Client) Files(ctx context.Context) (fs.FS, error) {
	gl, err := c.gitlabClient()
	if err != nil {
		return nil, err
	}
	sha, err := c.resolve(ctx, gl)
	if err != nil {
		return nil, err
	}
	var paths []string
	opt := &gitlab.ListTreeOptions{Ref: new(sha), Recursive: new(true), ListOptions: gitlab.ListOptions{PerPage: 100, Page: 1}}
	for {
		nodes, resp, err := gl.Repositories.ListTree(c.path, opt, gitlab.WithContext(ctx))
		if err != nil {
			return nil, fmt.Errorf("list the files of %s: %w", c, err)
		}
		for _, n := range nodes {
			if n.Type == "blob" {
				paths = append(paths, n.Path)
			}
		}
		if resp.NextPage == 0 {
			break
		}
		opt.Page = resp.NextPage
	}
	c.log.Debug().Str("commit", sha).Int("files", len(paths)).Msg("listed the tree")
	return tree.New(paths, func(name string) ([]byte, error) {
		c.log.Debug().Str("file", name).Msg("fetch")
		raw, _, err := gl.RepositoryFiles.GetRawFile(c.path, name, &gitlab.GetRawFileOptions{Ref: new(sha)}, gitlab.WithContext(ctx))
		return raw, err
	}), nil
}
