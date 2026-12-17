//go:build cli && corpus

package corpus

import (
	"net/url"
	"strings"
	"testing"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func TestGitLabCorpus(t *testing.T) {
	tests := []corpusCase{
		{name: "gitlab", repo: "https://gitlab.com/getplumber/examples/corpus/gitlab", tag: "v19.6.0-ee", commit: "4bcb6b6625b9d874eba1efd7bc36cdf075cdc27f", slow: true},
		{name: "gitlab-runner", repo: "https://gitlab.com/getplumber/examples/corpus/gitlab-runner", tag: "v19.5.3", commit: "33227fd48c5b411d0b49a74e129d187728abcc3b"},
		{name: "inkscape", repo: "https://gitlab.com/getplumber/examples/corpus/inkscape", tag: "INKSCAPE_1_4_4", commit: "dcaf3e7d9e6724cd18d6bd2b4f3d4f12ab691871"},
		{name: "wireshark", repo: "https://gitlab.com/getplumber/examples/corpus/wireshark", tag: "v4.6.10", commit: "eac916f07299d095108380200a1f3a5abb31d943"},
		{name: "fdroidclient", repo: "https://gitlab.com/getplumber/examples/corpus/fdroidclient", tag: "2.0.3", commit: "522dd82fa60ac52b31cccf9a457707477a3ce238"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runCorpus(t, providerGitLab, tt)
		})
	}
}

const gitlabCIFile = ".gitlab-ci.yml"

func gitlabCIJobs(t *testing.T, tt corpusCase) map[string]bool {
	t.Helper()
	token(t, providerGitLab)
	u, err := url.Parse(tt.repo)
	if err != nil {
		t.Fatal(err)
	}
	gl, err := gitlab.NewClient(tokens[providerGitLab].read(), gitlab.WithBaseURL(u.Scheme+"://"+u.Host))
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := gl.RepositoryFiles.GetRawFile(strings.TrimPrefix(u.Path, "/"), gitlabCIFile,
		&gitlab.GetRawFileOptions{Ref: &tt.commit}, gitlab.WithContext(t.Context()))
	if err != nil {
		t.Fatalf("read %s of %s: %v", gitlabCIFile, tt.repo, err)
	}
	jobs, err := ciJobs(data)
	if err != nil {
		t.Fatalf("%s of %s: %v", gitlabCIFile, tt.repo, err)
	}
	return jobs
}
