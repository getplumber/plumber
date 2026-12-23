package expr

import "strings"

// ValueRefs returns the references whose text an expression can expand
// to: both sides of `||`, the right side of `&&` (its left one comes out
// only when it is empty), the arguments of a call. A comparison, a `!`,
// or a contains / startsWith / endsWith call expands to true or false
// whatever it reads, so its references are left out, where Refs lists
// them. complete is false when a part that can come out is one the
// grammar does not cover.
func ValueRefs(expression string) (refs []string, complete bool) {
	expression = stripWrapper(expression)
	if isBlank(expression) {
		return nil, true
	}
	complete = true
	collectValueRefs(parse(expression), &refs, &complete)
	return refs, complete
}

func collectValueRefs(n node, out *[]string, complete *bool) {
	switch v := n.(type) {
	case nodeOr:
		collectValueRefs(v.left, out, complete)
		collectValueRefs(v.right, out, complete)
	case nodeAnd:
		collectValueRefs(v.right, out, complete)
	case nodeCall:
		switch strings.ToLower(v.name) {
		case "contains", "startswith", "endswith":
			return
		}
		for _, a := range v.args {
			collectValueRefs(a, out, complete)
		}
	case nodeRef:
		*out = append(*out, v.ref)
	case nodeUnknown:
		*complete = false
	}
}
