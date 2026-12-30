package github

import (
	"context"
	"fmt"
	"slices"
	"strings"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

const (
	queryTags   = 10
	maxTagPages = 20
	tagsFields  = "nodes { name target { " + objectFields + " } } " + pageInfo
)

type tagsAnswer struct {
	Refs page[model.GitRef] `json:"refs"`
}

type tagList struct {
	repository model.Reference
	pins       map[string]string
	cursor     *string
	done       bool
	err        error
}

func (r *importReader) versions(ctx context.Context, s *providergithub.Session) {
	lists := r.tagLists()
	for _, l := range lists {
		if refs := r.publicRefs[l.repository.Repository()]; refs.err != nil {
			l.err, l.done = refs.err, true
		} else if refs.commits != nil {
			l.addPublic(refs.commits)
		}
	}
	var g errgroup.Group
	g.SetLimit(parallelQueries)
	for chunk := range slices.Chunk(lists, queryTags) {
		g.Go(func() error {
			pending := slices.Clone(chunk)
			for range maxTagPages {
				pending = slices.DeleteFunc(pending, func(l *tagList) bool { return l.done })
				if len(pending) == 0 {
					break
				}
				readTags(ctx, s.GraphQL, pending)
			}
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // each list keeps its own error
	for _, l := range lists {
		if l.err != nil {
			r.in.Degraded.NotRead("the tags of "+l.repository.Repository(), reason(l.err))
		}
		for sha, tag := range l.pins {
			pin := document.TagKey(l.repository.Repository(), sha)
			r.doc.ImportData.Tags[pin] = tag
			if l.err == nil && model.TagVersions(tag) == nil {
				r.in.Log.Warn().Msgf("github: no version tag points at %s, so its version isn't known and its advisories aren't checked", pin)
			}
		}
	}
}

func (r *importReader) tagLists() []*tagList {
	var out []*tagList
	lists := map[string]*tagList{}
	for _, pin := range r.pins {
		repository := pin.Repository()
		if len(r.doc.ImportData.Vulnerabilities[repository]) == 0 {
			continue
		}
		if lists[repository] == nil {
			lists[repository] = &tagList{repository: pin, pins: map[string]string{}}
			out = append(out, lists[repository])
		}
		lists[repository].pins[strings.ToLower(pin.Ref)] = ""
	}
	return out
}

func readTags(ctx context.Context, client *ghapi.GraphQLClient, lists []*tagList) {
	add := func(part []*tagList, got answers[tagsAnswer]) {
		for i, l := range part {
			page, err := got.of(repositoryAlias(i))
			if err != nil {
				l.err, l.done = err, true
				continue
			}
			l.add(page)
		}
	}
	inHalves(lists, func(part []*tagList) error {
		got := send[tagsAnswer](ctx, client, tagsQuery(part))
		if !unfinished(got.err) {
			add(part, got)
		}
		return got.err
	}, func(part []*tagList, err error) { add(part, answers[tagsAnswer]{err: err}) })
}

func tagsQuery(lists []*tagList) *batch {
	b := &batch{variables: map[string]any{}}
	for i, l := range lists {
		fmt.Fprintf(&b.fields, "%s: repository(owner:%s,name:%s) { refs(refPrefix:\"refs/tags/\",first:100,after:%s,orderBy:{field:TAG_COMMIT_DATE,direction:DESC}) { %s } }\n",
			repositoryAlias(i), b.variable(fmt.Sprintf("owner%d", i), "String!", l.repository.Owner), b.variable(fmt.Sprintf("name%d", i), "String!", l.repository.Repo),
			b.variable(fmt.Sprintf("after%d", i), "String", l.cursor), tagsFields)
	}
	return b
}

func (l *tagList) add(page *tagsAnswer) {
	last := ""
	for _, tag := range page.Refs.Nodes {
		last = tag.Target.Commit()
		if best, pinned := l.pins[last]; pinned {
			l.pins[last] = model.MoreSpecificTag(best, tag.Name)
		}
	}
	_, unfinished := l.pins[last]
	for _, tag := range l.pins {
		unfinished = unfinished || !model.IsRelease(tag)
	}
	l.cursor = &page.Refs.PageInfo.EndCursor
	l.done = !page.Refs.PageInfo.HasNextPage || !unfinished
}
