# METADATA
# title: Shell scripts
# description: |
#   What the checks of both forges read in a shell script: whether it runs
#   code fetched from the network, and where.
package lib.scripts

# METADATA
# title: Unverified script
# description: |
#   True when the script runs code it fetched from the network, or an inline
#   base64 payload, without a checksum or signature check on the same text.
#   A fetch whose every target matches one of trusted_urls (globs, matched
#   with and without an https:// prefix) is left out. Each kind of sink
#   decides its own trust: a trusted fetch never covers another sink.
unverified(text, trusted_urls) if {
	visible := _visible(text)
	_fetched_or_inline_payload(visible, text)
	not _verified(visible)
	some family in ["visible", "substitution", "wrapped"]
	_sink(family, visible, text)
	not _trusted(family, visible, text, trusted_urls)
}

# METADATA
# title: Sources of a script
# description: |
#   What the script downloads its code from: each command that is unverified
#   on its own, or else the only address of the line, or of the script, that
#   is. With several, nobody knows which one runs. An address that matches
#   trusted_urls is left out, and so is one whose host is a variable, since
#   nobody knows whose it is.
sources(text, trusted_urls) := sort({s |
	some line in lines
	unverified(line, trusted_urls)
	some s in _line_sources(line, trusted_urls)
}) if {
	lines := _lines(text)
	some line in lines
	unverified(line, trusted_urls)
} else := _only({s | some line in _lines(text); some s in _known(line, trusted_urls)})

# METADATA
# title: Downloads of a command
# description: The addresses that the command downloads from, without the credentials and the values of the options.
downloads(text) := {address |
	some command in _fetch_commands(_without_spaces(text))
	some address in _addresses(command)
	host := _target_host(address)
	not contains(host, "$")
	not _local_host(host)
}

_lines(text) := [line | some line in split(joined, "\n"); not regex.match(`^\s*#`, line)] if {
	joined := regex.replace(regex.replace(text, `\\\r?\n`, " "), `(\||&&)[ \t]*\r?\n`, "$1 ")
}

_line_sources(line, trusted_urls) := {s | some part in risky; some s in _known(part, trusted_urls)} if {
	risky := {part | some part in regex.split(`;|&&|\|\|`, line); unverified(part, trusted_urls)}
	risky != set()
} else := {s | some s in _only(_known(line, trusted_urls))}

_known(text, trusted_urls) := {address | some address in downloads(text); not _trusted_target(address, trusted_urls)}

_only(found) := [s | count(found) == 1; some s in found]

_without_spaces(text) := regex.replace(short, `\$\{\{(?:\s|[^\s}]+\s)(?:[^}]|\}[^}])*\}\}`, "$${{…}}") if {
	short := regex.replace(text, `\$\{\{\s*([^\s}]+)\s*\}\}`, "$${{$1}}")
}

_addresses(command) := urls if {
	urls := {_address(word) | some word in _words(command); regex.match(`(?i)^(https?|ftps?)://`, word)}
	urls != set()
} else := {word |
	some word in _words(command)
	regex.match(_bare_host, word)
	not regex.match(_file_name, split(word, "/")[0])
}

_address(url) := regex.replace(regex.replace(url, `^(\w+://)[^/@]*@`, "$1"), `^(\w+://[^/:]+):(?:80|443)(/|$)`, "$1$2")

_words(command) := {word |
	some raw in regex.split(`\s+`, regex.replace(_without_options(command), `["']`, ""))
	word := trim(raw, "()`")
	word != ""
}

_without_options(command) := regex.replace(regex.replace(command, _value_option, " "), `[0-9&]?>+[ \t]*\S+`, " ") if {
	regex.match(`(?i)^curl`, command)
} else := regex.replace(regex.replace(command, _wget_value_option, " "), `[0-9&]?>+[ \t]*\S+`, " ")

_value := `(?:[ \t]*"[^"]*"|[ \t]*'[^']*'|[ \t]+[^\s"']\S*)`

_value_option := concat("", [
	`[ \t](?:-[a-zA-Z]*[oHuxdeAbFTmwKEXrCDc]|--(?:output|header|user|proxy|data[a-z-]*|referer|user-agent|`,
	$`cookie|cookie-jar|form|request|write-out|cacert|cert|key|resolve|connect-to))=?{_value}`,
])

_wget_value_option := concat("", [
	`[ \t](?:-[a-zA-Z]*[OoPUt]|--(?:output-document|output-file|header|user|password|referer|user-agent|`,
	$`post-data|directory-prefix))=?{_value}`,
])

# METADATA
# title: Line of the fetch
# description: |
#   The index of the first line of the script that fetches from the network
#   or carries the inline payload, 0 when no single line does.
fetch_offset(text) := min(offsets) if {
	offsets := {i | some i, line in split(text, "\n"); _fetched_or_inline_payload(_visible(line), line)}
	offsets != set()
} else := 0

# METADATA
# title: Script as quoted
# description: The script trimmed, without a trailing backtick that would close the quote early.
quoted(text) := trim_suffix(trim_space(text), _backtick)

_shell := `bash|sh|zsh|python[23]?|perl|ruby|dash|ksh`

_backtick := "`"

_visible(text) := regex.replace(regex.replace(regex.replace(text, `"[^"]*"`, ""), `'[^']*'`, ""), `\s+#.*`, "")

_verified(visible) if regex.match(`(?i)(sha256sum|sha512sum|sha1sum|shasum|gpg\s+--verify|cosign\s+verify)`, visible)

_sink("visible", visible, text) if _visible_sink(visible, text)

_sink("substitution", visible, text) if _substitution_sink(visible, text)

_sink("wrapped", _, text) if _wrapped_sink(text)

_stdin_head := `\|\s*(?:sudo(?:\s+-\S+)*\s+)?(?:env\s+)?(?:[A-Za-z_]\w*=\S*\s+)*(?:\S*/)?`

_stdin_tail := `(?:[ \t]+(?-i:-(?:-[a-z][\w-]*|[abd-zA-Z]+)?))*(?:[ \t]*$|[ \t]*[\n|;&)<>]|[ \t]+--(?:\s|$))`

_exec_from_stdin := $`{_stdin_head}(?:{_shell}){_stdin_tail}`

_visible_sink_patterns := [
	$`(?i)(curl|wget)\s+[^|&;\n]*{_exec_from_stdin}`,
	$`(?i)(curl|wget)\s+[^&;\n]*&&\s*(sudo\s+)?({_shell})\b`,
	$`(?i)(curl|wget)\s+[^;\n]*(?:>\s*\S+|-o\s+\S+)[^;\n]*(?:;|&&)\s*(sudo\s+)?({_shell})\b`,
]

_visible_sink(visible, _) if {
	some pattern in _visible_sink_patterns
	regex.match(pattern, visible)
}

_visible_sink(visible, _) if _inline_payload(visible)

_visible_sink(visible, text) if {
	not _heredoc(text)
	not _echo_of_local_data(visible, text)
	regex.match($`(?i){_exec_from_stdin}`, visible)
}

_inline_payload_pattern := $`(?i)(echo|printf)\s+[^|]*\|\s*base64\s+(-d|--decode)\s*{_exec_from_stdin}`

_inline_payload(visible) if regex.match(_inline_payload_pattern, visible)

_heredoc(text) if regex.match(`<<-?\s*['"]?\w+`, text)

_echo_of_local_data(visible, text) if {
	regex.match(`(?i)^\s*(echo|printf)\b`, visible)
	not regex.match(`(?i)\b(curl|wget|base64)\b`, text)
}

_fetched_or_inline_payload(visible, _) if _inline_payload(visible)

_fetched_or_inline_payload(_, text) if _network_fetch(text)

_fetch_command := `(?i)(?:^|[^\w.-])(curl|wget|nc|ncat|netcat)((?:[ \t]+[^\s|&;)]+)*)`

_network_fetch(text) if {
	some m in regex.find_all_string_submatch_n(_fetch_command, text, -1)
	tokens := [t | some raw in regex.split(`\s+`, trim_space(m[2])); t := trim(raw, `"'`); t != ""]
	_remote_target(tokens)
}

_remote_target(tokens) if {
	some t in tokens
	host := _target_host(t)
	not _local_host(host)
}

_remote_target(tokens) if {
	{h | some t in tokens; h := _target_host(t)} == set()
	some t in tokens
	not startswith(t, "-")
	contains(t, "$")
}

_url_host := `(?i)^(?:https?|ftps?)://(?:[^@/]*@)?(\[[^\]]*\]|[^:/?#]+)`

_bare_host := `(?i)^[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?(/\S*)?$`

_file_name := `(?i)\.(sh|bash|py|js|json|txt|ya?ml|xml|html?|log|out|zip|t?gz|tar|xz|bz2|deb|rpm|whl|exe|msi)$`

_target_host(t) := lower(m[0][1]) if {
	m := regex.find_all_string_submatch_n(_url_host, t, 1)
	m != []
} else := lower(host) if {
	not startswith(t, "-")
	regex.match(_bare_host, t)
	host := regex.replace(t, `[:/].*$`, "")
	not regex.match(_file_name, host)
}

_local_host(host) if host in {"localhost", "0.0.0.0", "[::1]", "::1", "host.docker.internal"}

_local_host(host) if startswith(host, "127.")

_front := $`(?i)(?:^|[\s;&|(])(?:sudo\s+)?(?:\S*/)?(?:{_shell})\s+`

_shell_c := $`{_front}[^;&|\n]*?-[a-zA-Z]*c[a-zA-Z]*`

_eval := `(?i)(?:^|[\s;&|(])eval`

_herestring := $`{_front}[^;&|\n]*?<<<`

_in_double_quotes := `"(?:[^"\n]*?[;&|(\n{]\s*)?`

_in_single_quotes := `'(?:[^'\n]*?[;&|(\n{]\s*)?`

_dollar_open := $`(?:{_in_double_quotes}\$\(|{_in_single_quotes}\$\(|\$\()[^)]*?\b(curl|wget)\b`

_backtick_command := $`[^{_backtick}]*?\b(curl|wget)\b`

_backtick_open := $`(?:{_in_double_quotes}{_backtick}|{_in_single_quotes}{_backtick}|{_backtick}){_backtick_command}`

_herestring_dollar_open := `(?:"[^"\n]*?\$\(|'[^'\n]*?\$\(|\$\()[^)]*?\b(curl|wget)\b`

_herestring_backtick_open := $`(?:"[^"\n]*?{_backtick}|'[^'\n]*?{_backtick}|{_backtick}){_backtick_command}`

_process_patterns := [
	$`{_front}(?:-\S+\s+)*<\(\s*(curl|wget)\b`,
	`(?i)(?:^|[\s;&|(])(?:sudo\s+)?(?:source|\.)\s+(?:-\S+\s+)*<\(\s*(curl|wget)\b`,
	$`{_front}(?:-\S+\s+)*<\s*<\(\s*(curl|wget)\b`,
]

_substitution_patterns := [
	[$`{_shell_c}\b`, $`{_shell_c}\s*{_dollar_open}`],
	[$`{_shell_c}\b`, $`{_shell_c}\s*{_backtick_open}`],
	[$`{_eval}\b`, $`{_eval}\s+{_dollar_open}`],
	[$`{_eval}\b`, $`{_eval}\s+{_backtick_open}`],
	[_herestring, $`{_herestring}\s*{_herestring_dollar_open}`],
	[_herestring, $`{_herestring}\s*{_herestring_backtick_open}`],
]

_substitution_sink(visible, _) if {
	some pattern in _process_patterns
	regex.match(pattern, visible)
}

_substitution_sink(visible, text) if {
	some [front, pattern] in _substitution_patterns
	regex.match(front, visible)
	regex.match(pattern, text)
}

_substitution_line(text) if {
	some pattern in _process_patterns
	regex.match(pattern, text)
}

_substitution_line(text) if {
	some [_, pattern] in _substitution_patterns
	regex.match(pattern, text)
}

_wrapped_patterns := [
	$`{_shell_c}\s*"([^"\n]*)"`,
	$`{_shell_c}\s*'([^'\n]*)'`,
	$`{_eval}\s+"([^"\n]*)"`,
	$`{_eval}\s+'([^'\n]*)'`,
]

_wrapped_contents(text) := {m[1] |
	some pattern in _wrapped_patterns
	some m in regex.find_all_string_submatch_n(pattern, text, -1)
}

_wrapped_sink(text) if {
	some content in _wrapped_contents(text)
	_visible_sink(_visible(content), content)
}

_trusted(family, visible, text, trusted_urls) if {
	targets := _targets(family, visible, text)
	targets != set()
	every target in targets {
		_trusted_target(target, trusted_urls)
	}
}

_targets("visible", visible, _) := {t |
	some command in _fetch_commands(visible)
	some t in _command_targets(command)
}

_targets("substitution", _, text) := {t |
	_substitution_line(text)
	some span in _fetch_spans(text)
	some command in _fetch_commands(span)
	some t in _command_targets(command)
}

_targets("wrapped", _, text) := {t |
	some content in _wrapped_contents(text)
	_visible_sink(content, content)
	some command in _fetch_commands(content)
	some t in _command_targets(command)
}

_span_patterns := [
	`\$\(((?:[^()]|\([^()]*\))*)\)`,
	$`{_backtick}([^{_backtick}]*){_backtick}`,
	`<\(((?:[^()]|\([^()]*\))*)\)`,
]

_fetch_spans(text) := {m[1] |
	some pattern in _span_patterns
	some m in regex.find_all_string_submatch_n(pattern, text, -1)
	regex.match(`(?i)\b(curl|wget)\b`, m[1])
}

_fetch_commands(text) := {c | some c in regex.find_n(`(?i)\b(?:curl|wget)\b[^;|&\n]*`, text, -1)}

_url_target := `https?://[^\s|;)'"]+`

_ip_target := `\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+)?(?:/[^\s|;)'"]*)?`

_host_target := `\b[a-zA-Z0-9][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9][a-zA-Z0-9-]+)+(?:/[^\s|;)'"]*)?`

_target_pattern := $`{_url_target}|{_ip_target}|{_host_target}`

_command_targets(command) := found if {
	found := {t | some t in regex.find_n(_target_pattern, command, -1)}
	found != set()
} else := {command}

_trusted_target(target, trusted_urls) if {
	some pattern in trusted_urls
	some candidate in [target, $"https://{target}"]
	glob.match(pattern, null, candidate)
}
