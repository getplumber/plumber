package control

import "strings"

const (
	OWASPFlowControl         = "CICD-SEC-1"
	OWASPAccessManagement    = "CICD-SEC-2"
	OWASPDependencyChain     = "CICD-SEC-3"
	OWASPPoisonedPipeline    = "CICD-SEC-4"
	OWASPPipelineAccess      = "CICD-SEC-5"
	OWASPHygiene             = "CICD-SEC-6"
	OWASPSystemConfiguration = "CICD-SEC-7"
	OWASPArtifactIntegrity   = "CICD-SEC-9"

	CWE78   = "CWE-78"
	CWE201  = "CWE-201"
	CWE212  = "CWE-212"
	CWE250  = "CWE-250"
	CWE306  = "CWE-306"
	CWE349  = "CWE-349"
	CWE454  = "CWE-454"
	CWE494  = "CWE-494"
	CWE506  = "CWE-506"
	CWE522  = "CWE-522"
	CWE532  = "CWE-532"
	CWE653  = "CWE-653"
	CWE706  = "CWE-706"
	CWE732  = "CWE-732"
	CWE829  = "CWE-829"
	CWE1104 = "CWE-1104"
	CWE1188 = "CWE-1188"
	CWE1395 = "CWE-1395"
)

type Label struct {
	ID   string
	Name string
	URL  string
}

func LookupLabel(id string) (Label, bool) {
	name, ok := labelNames()[id]
	if !ok {
		return Label{}, false
	}
	return Label{ID: id, Name: name, URL: labelURL(id, name)}, true
}

func labelURL(id, name string) string {
	if number, ok := strings.CutPrefix(id, "CICD-SEC-"); ok {
		page := strings.ReplaceAll(strings.ReplaceAll(name, " ", "-"), "-and-", "-And-")
		return "https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-0" + number + "-" + page
	}
	return "https://cwe.mitre.org/data/definitions/" + strings.TrimPrefix(id, "CWE-") + ".html"
}

func labelNames() map[string]string {
	return map[string]string{
		OWASPFlowControl:         "Insufficient Flow Control Mechanisms",
		OWASPAccessManagement:    "Inadequate Identity and Access Management",
		OWASPDependencyChain:     "Dependency Chain Abuse",
		OWASPPoisonedPipeline:    "Poisoned Pipeline Execution",
		OWASPPipelineAccess:      "Insufficient PBAC",
		OWASPHygiene:             "Insufficient Credential Hygiene",
		OWASPSystemConfiguration: "Insecure System Configuration",
		OWASPArtifactIntegrity:   "Improper Artifact Integrity Validation",
		CWE78:                    "Improper Neutralization of Special Elements used in an OS Command",
		CWE201:                   "Insertion of Sensitive Information Into Sent Data",
		CWE212:                   "Improper Removal of Sensitive Information Before Storage or Transfer",
		CWE250:                   "Execution with Unnecessary Privileges",
		CWE306:                   "Missing Authentication for Critical Functionality",
		CWE349:                   "Acceptance of Extraneous Untrusted Data With Trusted Data",
		CWE454:                   "External Initialization of Trusted Variables or Data Stores",
		CWE494:                   "Download of Code Without Integrity Check",
		CWE506:                   "Embedded Malicious Code",
		CWE522:                   "Insufficiently Protected Credentials",
		CWE532:                   "Insertion of Sensitive Information into Log File",
		CWE653:                   "Improper Isolation or Compartmentalization",
		CWE706:                   "Use of Incorrectly-Resolved Name or Reference",
		CWE732:                   "Incorrect Permission Assignment for Critical Resource",
		CWE829:                   "Inclusion of Functionality from Untrusted Control Sphere",
		CWE1104:                  "Use of Unmaintained Third Party Components",
		CWE1188:                  "Initialization of a Resource with an Insecure Default",
		CWE1395:                  "Dependency on Vulnerable Third-Party Component",
	}
}
