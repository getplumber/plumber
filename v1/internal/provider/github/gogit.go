package github

import (
	"context"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing/fstest"
	"time"

	"github.com/getplumber/plumber/v1/internal/provider/gogit"
)

func (c *Client) filesGoGit(ctx context.Context, sha, tok string, patterns []string) (fs.FS, error) {
	u := "https://" + c.host + "/" + c.owner + "/" + c.repo + ".git"
	paths, err := gogit.Tree(ctx, c.log, u, sha, "x-access-token", tok)
	if err != nil {
		return nil, err
	}
	want := gogit.Match(paths, patterns)
	start := time.Now()
	_, raw, gql, err := c.apiClients()
	if err != nil {
		return nil, err
	}
	files := fstest.MapFS{}
	for i := 0; i < len(want); i += 100 {
		batch := want[i:min(i+100, len(want))]
		var q strings.Builder
		q.WriteString("query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) {")
		for j, p := range batch {
			fmt.Fprintf(&q, " f%d: object(expression: %s) { ... on Blob { text isTruncated isBinary } }", j, strconv.Quote(sha+":"+p))
		}
		q.WriteString(" } }")
		var data struct {
			Repository map[string]*struct {
				Text        *string `json:"text"`
				IsTruncated bool    `json:"isTruncated"`
				IsBinary    bool    `json:"isBinary"`
			} `json:"repository"`
		}
		if err := gql.DoWithContext(ctx, q.String(), map[string]any{"owner": c.owner, "name": c.repo}, &data); err != nil {
			return nil, fmt.Errorf("read the files of %s: %w", c, err)
		}
		for j, p := range batch {
			b := data.Repository["f"+strconv.Itoa(j)]
			switch {
			case b == nil || b.IsBinary || b.Text == nil:
				continue
			case b.IsTruncated:
				content, err := c.raw(ctx, raw, p, sha)
				if err != nil {
					return nil, err
				}
				files[p] = &fstest.MapFile{Data: content}
			default:
				files[p] = &fstest.MapFile{Data: []byte(*b.Text)}
			}
		}
	}
	c.log.Info().Dur("took", time.Since(start)).Int("files", len(files)).Msg("files through GraphQL")
	return files, nil
}
