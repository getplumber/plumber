package lib.urls_test

import data.lib.urls

addresses := {
	"raw.githubusercontent.com/acme/x/%s/i.sh": true,
	"https://github.com/acme/x/raw/%s/i.sh": true,
	"https://github.com/acme/x/archive/%s.tar.gz": true,
	"https://gitlab.com/acme/x/-/raw/%s/i.sh": true,
	"https://example.com/dl/%s/i.sh": false,
}

test_names_a_commit[address] if {
	some address, want in addresses
	{true | urls.names_a_commit(sprintf(address, ["0123456789012345678901234567890123456789"]))} == {true | want}
}
