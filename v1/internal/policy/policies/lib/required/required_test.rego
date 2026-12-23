package lib.required_test

import data.lib.required

test_met if not required.missing([["x"], ["a", "b"]], {"a", "b"})

test_no_group if not required.missing([], {"a"})

test_empty_group_is_never_met if required.missing([[]], set()) == ""

test_missing if required.missing([["a", "x", "b"], ["c"]], {"x"}) == "`a` and `b`, or `c`"

test_listed if required.listed([["a", "b"], ["a", "c"]]) == {"a", "b", "c"}
