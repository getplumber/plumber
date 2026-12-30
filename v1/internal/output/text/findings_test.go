package text

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestPrinterOtherFindings(t *testing.T) {
	t.Parallel()
	low := finding.Finding{Code: "GH-WORKFLOW-USES-4", Severity: "low", File: "a.yml", Line: 2}
	medium := finding.Finding{Code: "GH-WORKFLOW-USES-3", Severity: "medium", File: "b.yml", Line: 1}
	setting := finding.Finding{Code: "GL-PROJECT-VARIABLES-1", Severity: "high", Path: &finding.Path{}}
	drawn := finding.Path{Steps: []finding.Step{{Code: medium.Code, File: "b.yml", Line: 1}}}
	drawnSetting := finding.Path{Steps: []finding.Step{{Code: setting.Code}}}
	unused := setting
	unused.Path, unused.Severity = nil, "low"
	tests := []struct {
		name     string
		findings []finding.Finding
		paths    []finding.Path
		want     string
	}{
		{name: "none"},
		{
			name: "the worst first, the same line once", findings: []finding.Finding{low, low, medium},
			want: ` 3 findings (--findings shows how to fix them)

    medium    GH-WORKFLOW-USES-3  Third-party action reference is not pinned by commit SHA  b.yml:1
    low       GH-WORKFLOW-USES-4  Action is hosted in an archived repository                a.yml:2 (2 times)

`,
		},
		{
			name: "without those of the paths", findings: []finding.Finding{medium, setting, unused}, paths: []finding.Path{drawn, drawnSetting},
			want: ` 1 other finding (--findings shows how to fix it)

    low       GL-PROJECT-VARIABLES-1  CI/CD settings variable is not protected  settings

`,
		},
		{
			name: "the second finding of a path, which the path gives no fix for", findings: []finding.Finding{medium, low},
			paths: []finding.Path{{Steps: []finding.Step{{Code: medium.Code, File: "b.yml", Line: 1}, {Code: low.Code, File: "a.yml", Line: 2}}}},
			want: ` 1 other finding (--findings shows how to fix it)

    low       GH-WORKFLOW-USES-4  Action is hosted in an archived repository  a.yml:2

`,
		},
		{name: "all on a path", findings: []finding.Finding{medium}, paths: []finding.Path{drawn}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPrinter(report.Report{Findings: tt.findings, Paths: tt.paths})
			p.otherFindings()
			assert.Equal(t, tt.want, p.out.String())
		})
	}
}

func TestPrinterFindingsByFile(t *testing.T) {
	t.Parallel()
	p := newPrinter(sample())
	p.findingsByFile()
	assert.Equal(t, ` a.yml

  critical  GH-WORKFLOW-RUN-1  Template injection in workflow script
      2 │   - run: echo ${{ x }}
        │               ╚══╦═══╝
        │                  ╚═ ${{ x }} runs as code.
    Fix      pass the text through an environment variable (env:), and quote it in the script
    Labels   CICD-SEC-4 · CWE-78
    Path     E  Anyone can use KEY

 settings

  low       GH-REPOSITORY-PROTECTION-1  Branch protection missing
        │   main isn't protected.
    Fix      protect the branch in the settings of the repository
    Labels   CICD-SEC-1 · CWE-732

`, p.out.String())
}
