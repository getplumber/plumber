package gitlab.ci.runners.authorized_runners_test

import data.gitlab.ci.runners.authorized_runners as policy

untagged(capabilities, scope, fields, scripts) := {
	"host": "",
	"jobs": [job("j", [request([], {})], fields)],
	"scripts": scripts,
	"config": object.union(settings([["corp"]], [], false), {
		"applies_to": {"capabilities": scope, "all_jobs": false},
		"capabilities": capabilities,
	}),
}

has(name, tool) := {message} if {
	message := concat("", [
		$"Job `j` has the capability `{name}` (`{tool}`) and ",
		"asks for no runner tag, which satisfies no authorized runner.",
	])
}

commands(tool, sources) := {"tool": tool, "commands": [glob_of(source) | some source in sources]}

secret_detection := {"name": "secret_detection", "recognizers": [
	commands("gitleaks", ["*gitleaks*"]),
	commands("betterleaks", ["*betterleaks*"]),
	commands("trufflehog", ["*trufflehog*"]),
	commands("detect-secrets", ["*detect-secrets*", "*detect_secrets*"]),
	commands("ggshield", ["*ggshield secret*", "*ggshield scan*"]),
]}

secrets_access := {"name": "secrets_access", "recognizers": [
	commands("vault", ["*vault *kv get*", "*vault read *", "*vault -* read *"]),
	commands("aws-secrets-manager", ["*aws *secretsmanager get-secret-value*"]),
	commands("aws-ssm-parameter-store", ["*aws *ssm get-parameter*--with-decryption*"]),
	commands("gcp-secret-manager", ["*gcloud *secrets versions access*"]),
	commands("azure-key-vault", ["*az *keyvault secret show*"]),
	commands("1password", ["*(op read *", "*`op read *", "op item get *", "op run *"]),
	commands("bitwarden", ["*bws secret get*", "*(bw get *", "*`bw get *"]),
	commands("doppler", ["*doppler secrets get*", "*doppler run *"]),
	commands("infisical", ["*infisical secrets get*", "*infisical run *"]),
	commands("conjur", ["*conjur variable get*", "summon *", "*`summon *"]),
	commands("kubernetes-secrets", ["*kubectl *get secret[ s/]*-o*", "*kubectl *get -* secret[ s/]*-o*"]),
	{"tool": "gitlab-secrets", "gitlab_keywords": [glob_of("secrets")]},
	{"tool": "oidc", "gitlab_keywords": [glob_of("id_tokens")]},
]}

builtin := [secret_detection, secrets_access]

scanners := {
	"sudo -u ci gitleaks detect": "gitleaks",
	"npx @gitleaks/gitleaks detect": "gitleaks",
	"python -m detect_secrets scan": "detect-secrets",
	"detect-secrets-hook --baseline x": "detect-secrets",
	"timeout 300 trufflehog filesystem .": "trufflehog",
	"gitleaks detect --no-git": "gitleaks",
	`sh -c "gitleaks detect"`: "gitleaks",
	"cat x | detect-secrets scan": "detect-secrets",
	"env GITLEAKS_CONFIG=.gl.toml gitleaks detect": "gitleaks",
	"betterleaks dir .": "betterleaks",
	`echo "a # b" && gitleaks detect`: "gitleaks",
	"ggshield secret scan ci": "ggshield",
	"ggshield scan ci": "ggshield",
}

test_scanner[line] if {
	some line, tool in scanners
	fields := {"commands": ["make build", line]}
	found := policy.deny with input as untagged(builtin, ["secret_detection"], fields, {})
	{f.message | some f in found} == has("secret_detection", tool)
}

test_no_scanner[line] if {
	some line in ["echo done", "ggshield iac scan ci", "make test"]
	found := policy.deny with input as untagged(builtin, ["secret_detection"], {"commands": [line]}, {})
	{f.message | some f in found} == set()
}

test_no_command if policy.deny == set() with input as untagged(builtin, ["secret_detection"], {}, {})

secret_reads := {
	"export DB=$(op read op://Production/db/password)": "1password",
	"op item get deploy-key --fields password": "1password",
	"op run --env-file=.env -- ./deploy.sh": "1password",
	"bws secret get 7a3c0e1d-0000-0000-0000-000000000000": "bitwarden",
	"TOKEN=$(bw get password registry)": "bitwarden",
	"doppler secrets get DB_URL --plain": "doppler",
	"doppler run -- ./deploy.sh": "doppler",
	"infisical secrets get DB_URL --plain": "infisical",
	"infisical run --env=prod -- ./deploy.sh": "infisical",
	"conjur variable get -i prod/db/password": "conjur",
	"summon --provider summon-conjur ./deploy.sh": "conjur",
	"TOKEN=`op read op://Production/registry/token`": "1password",
	"TOKEN=`bw get password registry`": "bitwarden",
	"OUT=`summon ./print-env.sh`": "conjur",
	"aws ssm get-parameter --name /prod/db/password --with-decryption --query Parameter.Value": "aws-ssm-parameter-store",
	"aws ssm get-parameters-by-path --path /prod --recursive --with-decryption": "aws-ssm-parameter-store",
	"kubectl get secret db-credentials -o jsonpath='{.data.password}'": "kubernetes-secrets",
	"kubectl -n production get secret db -o yaml": "kubernetes-secrets",
	"kubectl get -n production secret db --output=json": "kubernetes-secrets",
	"kubectl get secrets -A -o yaml": "kubernetes-secrets",
	"vault -namespace=team kv get -field=token secret/data/app": "vault",
	"vault -namespace=team read -field=value secret/app": "vault",
	"aws --region eu-west-1 ssm get-parameter --name /prod/db --with-decryption": "aws-ssm-parameter-store",
	"aws --profile prod secretsmanager get-secret-value --secret-id db": "aws-secrets-manager",
	"gcloud --project prod secrets versions access latest --secret=db": "gcp-secret-manager",
	"az --subscription prod keyvault secret show --vault-name kv --name db": "azure-key-vault",
}

test_secret_read[line] if {
	some line, tool in secret_reads
	found := policy.deny with input as untagged(builtin, ["secrets_access"], {"commands": [line]}, {})
	{f.message | some f in found} == has("secrets_access", tool)
}

test_no_secret_read[line] if {
	some line in [
		"aws ssm get-parameter --name /prod/app/region",
		"kubectl get secrets -A",
		"kubectl get secretproviderclass vault-db",
		"while loop read x; do echo $x; done",
	]
	found := policy.deny with input as untagged(builtin, ["secrets_access"], {"commands": [line]}, {})
	{f.message | some f in found} == set()
}

fields_of := {
	"secrets:": {"fields": {"gitlab_keywords": ["script", "secrets"]}, "want": has("secrets_access", "gitlab-secrets")},
	"id_tokens:": {"fields": {"gitlab_keywords": ["id_tokens", "script"]}, "want": has("secrets_access", "oidc")},
	"tags:": {"fields": {"gitlab_keywords": ["script", "tags"]}, "want": set()},
	"a script of the repository": {
		"fields": {"commands": ["./deploy.sh"], "scripts": ["deploy.sh"]},
		"want": has("secrets_access", "vault"),
	},
	"a script that isn't read": {"fields": {"commands": ["./x.sh"], "scripts": ["x.sh"]}, "want": set()},
	"the scripts of a recognizer come before the next recognizer": {
		"fields": {"commands": ["doppler run -- ./deploy.sh"], "scripts": ["deploy.sh"]},
		"want": has("secrets_access", "vault"),
	},
}

repository := {"deploy.sh": ["set -e", "vault kv get secret/app"]}

test_field[name] if {
	some name, tc in fields_of
	found := policy.deny with input as untagged(builtin, ["secrets_access"], tc.fields, repository)
	{f.message | some f in found} == tc.want
}

scan := {"name": "scan", "recognizers": [
	{"tool": "img", "images": [glob_of("docker.io/zricethezav/gitleaks")]},
	{"tool": "tpl", "gitlab_include_template": [glob_of("Jobs/Secret-Detection*")]},
	{"tool": "cmp", "gitlab_include_component": [glob_of("*/secret-detection/*")]},
	{"tool": "prj", "gitlab_include_project": [glob_of("security/*")]},
	{"tool": "rpt", "gitlab_report_types": [glob_of("secret_detection")]},
]}

other := {"name": "other", "recognizers": [{"tool": "", "commands": [glob_of("npm *"), glob_of("make *")]}]}

in_order := {"name": "in_order", "recognizers": [{
	"tool": "",
	"images": [glob_of("docker.io/*")],
	"gitlab_keywords": [glob_of("secrets")],
	"commands": [glob_of("helm *"), glob_of("make *")],
}]}

unusable_first := {"name": "unusable", "recognizers": [
	{"tool": "bad", "commands": [{"source": "[z-a]"}]},
	{"tool": "t", "commands": [glob_of("make *")]},
]}

declared := [scan, other, in_order, unusable_first]

orders := {
	"nothing": {"scope": ["scan"], "fields": {}, "want": set()},
	"an image": {
		"scope": ["scan"],
		"fields": {"images": ["docker.io/zricethezav/gitleaks"]},
		"want": has("scan", "img"),
	},
	"a template": {
		"scope": ["scan"],
		"fields": {"gitlab_include_template": ["Jobs/Secret-Detection.gitlab-ci.yml"]},
		"want": has("scan", "tpl"),
	},
	"a component": {
		"scope": ["scan"],
		"fields": {"gitlab_include_component": ["gitlab.com/components/secret-detection/secret-detection"]},
		"want": has("scan", "cmp"),
	},
	"a project": {
		"scope": ["scan"],
		"fields": {"gitlab_include_project": ["security/ci"]},
		"want": has("scan", "prj"),
	},
	"a report": {
		"scope": ["scan"],
		"fields": {"gitlab_report_types": ["secret_detection"]},
		"want": has("scan", "rpt"),
	},
	"the first recognizer that matches": {
		"scope": ["scan"],
		"fields": {"images": ["docker.io/zricethezav/gitleaks"], "gitlab_report_types": ["secret_detection"]},
		"want": has("scan", "img"),
	},
	"two capabilities, the first of the list": {
		"scope": ["other", "scan"],
		"fields": {"gitlab_report_types": ["secret_detection"], "commands": ["make all"]},
		"want": has("scan", "rpt"),
	},
	"a capability out of scope": {
		"scope": ["other"],
		"fields": {"gitlab_report_types": ["secret_detection"]},
		"want": set(),
	},
	"no tool, the pattern that matched": {
		"scope": ["other"],
		"fields": {"commands": ["make all"]},
		"want": has("other", "make *"),
	},
	"images before keywords and commands": {
		"scope": ["in_order"],
		"fields": {"images": ["docker.io/x"], "gitlab_keywords": ["secrets"], "commands": ["make all"]},
		"want": has("in_order", "docker.io/*"),
	},
	"commands before scripts": {
		"scope": ["in_order"],
		"fields": {"commands": ["make all"], "scripts": ["helm.sh"]},
		"want": has("in_order", "make *"),
	},
	"no script": {"scope": ["in_order"], "fields": {"commands": ["./x.sh"]}, "want": set()},
	"a pattern that isn't a glob is skipped": {
		"scope": ["unusable"],
		"fields": {"commands": ["make all"]},
		"want": has("unusable", "t"),
	},
}

test_order[name] if {
	some name, tc in orders
	found := policy.deny with input as untagged(declared, tc.scope, tc.fields, {"helm.sh": ["helm upgrade"]})
	{f.message | some f in found} == tc.want
}
