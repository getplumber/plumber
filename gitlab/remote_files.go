package gitlab

// Remote repository files (#254): reading the mise files of a project
// that is not checked out lists the tree once and reads the files in
// batches.
//
// The listing is REST: GET /projects/:id/repository/tree?recursive=true
// with keyset pagination (100 entries a page). GraphQL's Repository.tree
// also pages at 100, but it loads the whole tree and pages through it in
// memory on every request, and a query is bounded by complexity 250 and
// 10,000 characters. The contents are GraphQL: Repository.blobs(paths:)
// reads many files in one query (GitLab 13.11 and later), where REST
// reads one file a request. The sizes are asked first, so a file over the
// cap is never downloaded. When the blobs query fails (an older instance),
// each file is read over REST, its size checked first.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/machinebox/graphql"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/repofs"
)

const (
	// treePageSize is the most entries GitLab returns per tree page.
	treePageSize = 100
	// blobsPerQuery bounds the files one blobs query reads: each path
	// costs 1 of the 250 complexity points.
	blobsPerQuery = 50
	// maxBlobBytes is the largest file whose content is used (the mise
	// scan reads 2 MiB at most).
	maxBlobBytes = 2 << 20
)

// RemoteFiles reads a GitLab project at one ref as a repofs.Source.
type RemoteFiles struct {
	rest    *gitlab.Client
	gql     *graphql.Client
	token   string
	project string
	ref     string
}

// NewRemoteFiles reads project (its full path) at ref (a commit SHA or a
// branch) on the instance at instanceURL.
func NewRemoteFiles(project, ref, token, instanceURL string, conf *configuration.Configuration) (*RemoteFiles, error) {
	rest, err := GetNewGitlabClient(token, instanceURL, conf)
	if err != nil {
		return nil, err
	}
	return &RemoteFiles{rest: rest, gql: GetGraphQLClient(instanceURL, conf), token: token, project: project, ref: ref}, nil
}

// List implements repofs.Source: the whole repository, a page of 100
// entries a request.
func (r *RemoteFiles) List(ctx context.Context) ([]repofs.Entry, error) {
	opt := &gitlab.ListTreeOptions{
		ListOptions: gitlab.ListOptions{Pagination: "keyset", PerPage: treePageSize},
		Ref:         new(r.ref),
		Recursive:   new(true),
	}
	var entries []repofs.Entry
	reqOpts := []gitlab.RequestOptionFunc{gitlab.WithContext(ctx)}
	for {
		nodes, resp, err := r.rest.Repositories.ListTree(r.project, opt, reqOpts...)
		if err != nil && entries == nil && resp != nil && resp.StatusCode == http.StatusNotFound {
			// An empty repository has no tree (404 "Tree Not Found"): it
			// holds no mise file. The ref comes from the API itself, so a
			// 404 is not a ref that does not exist.
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("list the repository tree of %s at %s: %w", r.project, r.ref, err)
		}
		for _, n := range nodes {
			mode, err := strconv.ParseUint(n.Mode, 8, 32)
			if err != nil {
				continue
			}
			if m, ok := repofs.GitMode(uint32(mode)); ok {
				entries = append(entries, repofs.Entry{Path: n.Path, Mode: m})
			}
		}
		next, more := gitlab.WithNext(resp)
		if !more {
			return entries, nil
		}
		reqOpts = []gitlab.RequestOptionFunc{gitlab.WithContext(ctx), next}
	}
}

// sizesQuery asks each file's size, contentQuery its text: the text is
// only asked for files under the cap.
const (
	sizesQuery = `query remoteFileSizes($fullPath: ID!, $ref: String!, $paths: [String!]!, $first: Int!) {
	project(fullPath: $fullPath) {
		repository {
			blobs(ref: $ref, paths: $paths, first: $first) {
				nodes { path rawSize }
			}
		}
	}
}`
	contentQuery = `query remoteFiles($fullPath: ID!, $ref: String!, $paths: [String!]!, $first: Int!) {
	project(fullPath: $fullPath) {
		repository {
			blobs(ref: $ref, paths: $paths, first: $first) {
				nodes { path rawSize rawTextBlob }
			}
		}
	}
}`
)

type blobsResponse struct {
	Project *struct {
		Repository *struct {
			Blobs struct {
				Nodes []blobNode `json:"nodes"`
			} `json:"blobs"`
		} `json:"repository"`
	} `json:"project"`
}

// Read implements repofs.Source. A path GitLab does not return is left
// out; a file over 2 MiB comes back with its size and no content, and a
// file without text (binary) with an error.
func (r *RemoteFiles) Read(ctx context.Context, paths []string) (map[string]repofs.Blob, error) {
	out := map[string]repofs.Blob{}
	for start := 0; start < len(paths); start += blobsPerQuery {
		chunk := paths[start:min(start+blobsPerQuery, len(paths))]
		if err := r.readGraphQL(ctx, chunk, out); err != nil {
			logger.WithError(err).Debug("blobs query failed, reading the files over REST")
			r.readREST(ctx, chunk, out)
		}
	}
	return out, nil
}

// readGraphQL reads chunk in two queries: every size, then the text of
// the files under the cap. A file over it comes back with its size only.
func (r *RemoteFiles) readGraphQL(ctx context.Context, chunk []string, out map[string]repofs.Blob) error {
	sizes, err := r.blobs(ctx, sizesQuery, chunk)
	if err != nil {
		return err
	}
	var small []string
	for _, n := range sizes {
		if size := int64(n.RawSize); size > maxBlobBytes {
			out[n.Path] = repofs.Blob{Size: size}
		} else {
			small = append(small, n.Path)
		}
	}
	if len(small) == 0 {
		return nil
	}
	nodes, err := r.blobs(ctx, contentQuery, small)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		size := int64(n.RawSize)
		switch {
		case size > maxBlobBytes:
			out[n.Path] = repofs.Blob{Size: size}
		case n.RawTextBlob == nil:
			out[n.Path] = repofs.Blob{Size: size, Err: errors.New("binary file")}
		default:
			out[n.Path] = repofs.Blob{Data: []byte(*n.RawTextBlob), Size: size}
		}
	}
	return nil
}

type blobNode = struct {
	Path        string  `json:"path"`
	RawSize     bigInt  `json:"rawSize"`
	RawTextBlob *string `json:"rawTextBlob"`
}

// blobs runs one blobs query over paths.
func (r *RemoteFiles) blobs(ctx context.Context, query string, paths []string) ([]blobNode, error) {
	req := graphql.NewRequest(query)
	req.Var("fullPath", r.project)
	req.Var("ref", r.ref)
	req.Var("paths", paths)
	req.Var("first", len(paths))
	req.Header.Add("Authorization", "Bearer "+r.token)
	var resp blobsResponse
	if err := r.gql.Run(ctx, req, &resp); err != nil {
		return nil, err
	}
	if resp.Project == nil || resp.Project.Repository == nil {
		return nil, fmt.Errorf("project %s not found", r.project)
	}
	return resp.Project.Repository.Blobs.Nodes, nil
}

// readREST reads each file over REST, its size first (a HEAD request) so
// a file over the cap is never downloaded: the fallback when the blobs
// query is not available, two requests a file.
func (r *RemoteFiles) readREST(ctx context.Context, chunk []string, out map[string]repofs.Blob) {
	for _, p := range chunk {
		meta, resp, err := r.rest.RepositoryFiles.GetFileMetaData(r.project, p, &gitlab.GetFileMetaDataOptions{Ref: new(r.ref)}, gitlab.WithContext(ctx))
		switch {
		case err != nil && resp != nil && resp.StatusCode == http.StatusNotFound:
			continue // nothing there: the caller reports it
		case err != nil:
			out[p] = repofs.Blob{Err: err}
			continue
		case meta.Size > maxBlobBytes:
			out[p] = repofs.Blob{Size: meta.Size}
			continue
		}
		data, _, err := r.rest.RepositoryFiles.GetRawFile(r.project, p, &gitlab.GetRawFileOptions{Ref: new(r.ref)}, gitlab.WithContext(ctx))
		switch {
		case err != nil:
			out[p] = repofs.Blob{Err: err}
		case len(data) > maxBlobBytes:
			out[p] = repofs.Blob{Size: int64(len(data))}
		default:
			out[p] = repofs.Blob{Data: data, Size: int64(len(data))}
		}
	}
}

// bigInt reads a GraphQL BigInt, which GitLab sends as a string (a number
// is read too).
type bigInt int64

func (b *bigInt) UnmarshalJSON(data []byte) error {
	n, err := strconv.ParseInt(strings.Trim(string(data), `"`), 10, 64)
	if err != nil {
		return err
	}
	*b = bigInt(n)
	return nil
}
