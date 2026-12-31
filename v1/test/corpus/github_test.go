//go:build cli && corpus

package corpus

import "testing"

func TestGitHubCorpus(t *testing.T) {
	tests := []corpusCase{
		{name: "node", repo: "https://github.com/nodejs/node", tag: "v26.13.1", commit: "e9c277643b0249c50f6e6de5413be8a88ea11b6a"},
		{
			name: "next.js", repo: "https://github.com/vercel/next.js", tag: "v16.4.6", commit: "54b876b6b161b0ecda19562eb264bec637e60d6d",
			degraded: true,
		},
		{name: "vscode", repo: "https://github.com/microsoft/vscode", tag: "1.147.0", commit: "8a14f0cc1b08d531eb83255ea3764ae22aa932b5"},
		{name: "terraform", repo: "https://github.com/hashicorp/terraform", tag: "v1.17.2", commit: "ae094fc0ee6d4f3d2a990b40ac48a6d2dbaeb53e"},
		{name: "kubernetes", repo: "https://github.com/kubernetes/kubernetes", tag: "v1.37.2", commit: "c50e5395f1ae2d4a2c05f28fdcc38c0916cc1a32"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runCorpus(t, providerGitHub, tt)
		})
	}
}

func TestGitHubV1Corpus(t *testing.T) {
	tests := []corpusCase{
		{name: "cli", repo: "https://github.com/cli/cli", tag: "v2.108.0", commit: "2f28d66fec4786d7e0fe6e549407932b73435b81"},
		{name: "trivy", repo: "https://github.com/aquasecurity/trivy", tag: "v0.77.0", commit: "4443afacf0ed5869ea54462418ba06d9aaecdc0d"},
		{name: "helm", repo: "https://github.com/helm/helm", tag: "v4.3.3", commit: "cd79a8946f4c14b5c153fe988f14d0b2fe32f11c"},
		{name: "goreleaser", repo: "https://github.com/goreleaser/goreleaser", tag: "v2.20.7", commit: "e30a3e02f04f0ee596546ab8b78932ee714721b7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runV1Corpus(t, providerGitHub, tt)
		})
	}
}
