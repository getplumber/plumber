package migrate

import "strings"

var fieldRenames = map[string]string{
	"containerImagesMustBePinnedByDigest": "must_be_pinned_by_digest",
}

func snakeCase(key string) string {
	var b strings.Builder
	for i := range len(key) {
		c := key[i]
		if c >= 'A' && c <= 'Z' {
			if i > 0 && (key[i-1] >= 'a' && key[i-1] <= 'z' || key[i-1] >= '0' && key[i-1] <= '9') {
				b.WriteByte('_')
			}
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func v1Key(key string) string {
	if renamed, ok := fieldRenames[key]; ok {
		return renamed
	}
	return snakeCase(key)
}
