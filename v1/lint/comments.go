//go:build ruleguard

package lint

import "github.com/quasilyte/go-ruleguard/dsl"

func noComments(m dsl.Matcher) {
	m.MatchComment(`(?s)(?P<comment>^.+$)`).
		Where(!m["comment"].Text.Matches(`^//(go:|nolint:)`)).
		Report(`no comments in v1/ code: see docs/decisions/0001-no-comments-in-code.md`)
}
