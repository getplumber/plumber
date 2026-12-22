package gitlab

import (
	"context"
	"fmt"
	"net/http"
	"regexp"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const maxMembers = 20 * perPage

var (
	errTooManyMembers = fmt.Errorf("the project has over %d members", maxMembers)
	accessTokenBot    = regexp.MustCompile(`^(project|group)_\d+_bot(\d*|_[A-Za-z0-9]+)$`)
)

type member struct {
	Username        string                  `json:"username"`
	State           string                  `json:"state"`
	MembershipState string                  `json:"membership_state"`
	AccessLevel     gitlab.AccessLevelValue `json:"access_level"`
}

func (r *reader) members(ctx context.Context) (model.MemberCounts, error) {
	list, reached, err := collectAtMost(func(p gitlab.PaginationOptionFunc) ([]member, *gitlab.Response, error) {
		opt := &gitlab.ListProjectMembersOptions{Page: 1, PerPage: perPage}
		req, err := r.s.API.NewRequest(http.MethodGet, fmt.Sprintf("projects/%d/members/all", r.s.Project.ID), opt, []gitlab.RequestOptionFunc{gitlab.WithContext(ctx), p})
		if err != nil {
			return nil, nil, err
		}
		var page []member
		resp, err := r.s.API.Do(req, &page)
		if err == nil && resp.TotalItems > maxMembers {
			err = errTooManyMembers
		}
		return page, resp, err
	}, maxMembers+1)
	switch {
	case err != nil:
		return model.MemberCounts{}, err
	case reached:
		return model.MemberCounts{}, errTooManyMembers
	}
	return countMembers(list), nil
}

func countMembers(list []member) model.MemberCounts {
	levels := map[gitlab.AccessLevelValue]int{}
	total := 0
	for _, m := range list {
		if holdsAccess(m) {
			levels[m.AccessLevel]++
			total++
		}
	}
	return model.MemberCounts{
		Owner:      levels[gitlab.OwnerPermissions],
		Maintainer: levels[gitlab.MaintainerPermissions],
		Developer:  levels[gitlab.DeveloperPermissions],
		Total:      total,
	}
}

func holdsAccess(m member) bool {
	switch m.State {
	case "blocked", "ldap_blocked", "banned", "blocked_pending_approval":
		return false
	}
	return m.MembershipState != "awaiting" && !accessTokenBot.MatchString(m.Username)
}
