package github

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

const (
	pageSize      = 100
	smallPageSize = 25
	pageInfo      = "pageInfo { hasNextPage endCursor }"
)

var errNoAnswer = errors.New("GitHub gave no answer")

type page[T any] struct {
	Nodes    []T `json:"nodes"`
	PageInfo struct {
		HasNextPage bool   `json:"hasNextPage"`
		EndCursor   string `json:"endCursor"`
	} `json:"pageInfo"`
}

type sections = answers[json.RawMessage]

func section[T any](a sections, alias string) (*T, error) {
	raw, err := a.of(alias)
	if err != nil {
		return nil, err
	}
	var out T
	return &out, json.Unmarshal(*raw, &out)
}

func openSection(b *batch, s *providergithub.Session, alias string) {
	fmt.Fprintf(&b.fields, "%s: repository(owner:%s,name:%s) { ", alias, b.variable("owner_"+alias, "String!", s.Owner), b.variable("name_"+alias, "String!", s.Repo))
}

type listing struct {
	connection func(b *batch, alias string) string
	fields     string
	limit      int
}

func (l listing) ask(b *batch, s *providergithub.Session, alias string, after *string, size int) {
	openSection(b, s, alias)
	fmt.Fprintf(&b.fields, "list: %s,first:%d,after:%s) { %s nodes { %s } } }\n",
		l.connection(b, alias), min(size, cmp.Or(l.limit, size)), b.variable("after_"+alias, "String", after), pageInfo, l.fields)
}

func listed[T any](a sections, alias string) (*page[T], error) {
	got, err := section[struct {
		List *page[T] `json:"list"`
	}](a, alias)
	if err != nil {
		return nil, err
	}
	if got.List == nil {
		return nil, errNoAnswer
	}
	return got.List, nil
}

func list[T any](ctx context.Context, s *providergithub.Session, l listing) (found []T, more bool, err error) {
	return following[T](ctx, s, l, nil)
}

func following[T any](ctx context.Context, s *providergithub.Session, l listing, first *page[T]) (found []T, more bool, err error) {
	var after *string
	next, size := first, pageSize
	for {
		if next == nil {
			b := &batch{variables: map[string]any{}}
			l.ask(b, s, "next", after, size)
			next, err = listed[T](send[json.RawMessage](ctx, s.GraphQL, b), "next")
			if unfinished(err) && size > smallPageSize {
				size, next = smallPageSize, nil
				continue
			}
			if err != nil {
				return nil, false, err
			}
		}
		found = append(found, next.Nodes...)
		if !next.PageInfo.HasNextPage || l.limit > 0 && len(found) >= l.limit {
			return found, next.PageInfo.HasNextPage, nil
		}
		after, next = &next.PageInfo.EndCursor, nil
	}
}
