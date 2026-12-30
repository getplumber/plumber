# METADATA
# title: What the attack paths share
# description: |
#   The letter of a path that anyone can start, and the words of its title.
package lib.attack

# METADATA
# description: The letter of a path that anyone can start. A barrier, or a doubt about one, makes it a D.
grade(barriers) := "E" if {
	barriers == []
} else := "D"

# METADATA
# description: The names as a list that a person reads, with the first three only when there are more than four.
listed(names) := names[0] if {
	count(names) == 1
} else := $"{concat(", ", array.slice(names, 0, count(names) - 1))} and {names[count(names) - 1]}" if {
	count(names) < 5
} else := $"{concat(", ", array.slice(names, 0, 3))} and {count(names) - 3} other secrets"
