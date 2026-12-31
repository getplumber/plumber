//go:build cli && e2e

package e2e

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var throttled = regexp.MustCompile(`429 Too Many Requests|Rate limit exceeded after \d+ retry attempts|secondary rate limit`)

var githubLimit = regexp.MustCompile(`API rate limit exceeded|rate limit reached`)

const retryWait = time.Minute

func runRetrying(t *testing.T, sb *sandbox, provider string, tt e2eCase) (stdout, stderr string, code int) {
	t.Helper()
	report := filepath.Join(sb.work, "report.json")
	for attempt := 0; ; attempt++ {
		if err := os.Remove(report); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		stdout, stderr, code = sb.runPlumber(t.Context(), tt.args)
		if _, err := os.Stat(report); err == nil && (code == 0 || code == 1) {
			return stdout, stderr, code
		}
		out := stdout + stderr
		if tt.public && strings.Contains(out, "rate limit") {
			t.Skip("the hourly limit of requests without a token is reached: nothing was compared")
		}
		if provider == providerGitHub && githubLimit.MatchString(out) {
			t.Fatal("GitHub's API rate limit is reached: rerun after it resets, nothing was compared")
		}
		if !throttled.MatchString(out) {
			return stdout, stderr, code
		}
		if attempt == 3 {
			t.Fatalf("%s kept throttling the run (rate limit): rerun later, nothing was compared\n%s",
				provider, throttled.FindString(out))
		}
		if deadline, ok := t.Deadline(); ok && time.Until(deadline) < 2*retryWait {
			t.Fatalf("%s throttled the run and the go test -timeout is too close to wait: rerun later, nothing was compared", provider)
		}
		t.Logf("%s throttled the run, retrying in a minute (%d/3)", provider, attempt+1)
		time.Sleep(retryWait)
	}
}
