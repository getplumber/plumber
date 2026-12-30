package catalog

func UnverifiedScriptsIssues(code string) []Issue {
	return []Issue{
		{
			Code:        code,
			OldCode:     "ISSUE-411",
			Setting:     "unverified_scripts",
			Severity:    SeverityHigh,
			Title:       "Unverified script execution",
			Fix:         "download the script to a file, check its checksum, then run it",
			OWASP:       OWASPDependencyChain,
			CWE:         CWE494,
			Description: "A CI/CD job executes a script without integrity verification: pipe-to-shell (curl | bash), download-then-exec, redirect-then-exec, base64-decode-to-shell (Megalodon-style), or any command piped into bash/sh. An attacker can exfiltrate CI secrets via a compromised URL or obfuscated inline payload.",
			Remediation: "Download scripts to a file, verify checksum or signature on the same line, then execute. Avoid piping remote or encoded content directly into a shell. Vendor scripts in-repo or use trusted package managers.",
			Role:        RoleEntry,
			EntryKind:   EntryMutableDependency,
		},
	}
}
