//go:build ruleguard

package lint

import "github.com/quasilyte/go-ruleguard/dsl"

func noComments(m dsl.Matcher) {
	m.MatchComment(`(?s)(?P<comment>^.+$)`).
		Where(!m["comment"].Text.Matches(`^//(go:|nolint:| Package [a-z0-9]+ )`)).
		Report(`no comments in v1/ code, except one line that starts with Package above the package clause: see docs/decisions/0001-no-comments-in-code.md`)
}
