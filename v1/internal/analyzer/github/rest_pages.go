package github

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

const maxRESTPages = 5

var nextPage = regexp.MustCompile(`<([^>]+)>; rel="next"`)

func readPages[T any](ctx context.Context, s *providergithub.Session, address string) ([]T, error) {
	out := []T{}
	for range maxRESTPages {
		list, next, err := readPage[T](ctx, s, address)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
		if next == "" {
			return out, nil
		}
		address = next
	}
	return nil, fmt.Errorf("more than %d pages of answers", maxRESTPages)
}

func readPage[T any](ctx context.Context, s *providergithub.Session, address string) (list []T, next string, err error) {
	res, err := s.REST.RequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, "", err
	}
	defer func() { err = errors.Join(err, res.Body.Close()) }()
	if m := nextPage.FindStringSubmatch(res.Header.Get("Link")); m != nil {
		next = m[1]
	}
	err = json.UnmarshalRead(res.Body, &list)
	return list, next, err
}
