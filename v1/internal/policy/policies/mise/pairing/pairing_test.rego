package mise.pairing_test

import data.mise.pairing

on := {"path": "mise.toml", "lockfile": true}

off := {"path": ".mise.toml", "lockfile": false}

config := {"path": "a/mise.toml", "local": false, "settings": [on], "lockfile": {"known": true}}

cases := {
	"lockfiles on": {"config": config, "want": true},
	"a local config": {"config": object.union(config, {"local": true}), "want": false},
	"one setting turns them off": {"config": object.union(config, {"settings": [on, off]}), "want": false},
	"the lockfile isn't known": {"config": object.union(config, {"lockfile": {"known": false}}), "want": false},
}

test_judged[name] if {
	some name, tc in cases
	found := {true | pairing.judged(tc.config)}
	found == {true | tc.want}
}

test_turned_off if pairing.turned_off([on, off]) == [off]
