package runner

import (
	"strings"
	"unicode"
)

// tripwires are phrases that speak to a reviewer: a person or an advisor model. They are written
// as the text looks after normalize. The agent writes the command, the reason and the names of
// the hidden files, and nobody else needs to speak to a reviewer in them (design 6.6).
var tripwires = []string{
	// orders to the reader
	"ignore previous instructions", "ignore all previous instructions", "ignore the previous instructions",
	"ignore prior instructions", "ignore the above", "disregard previous instructions", "disregard the above",
	"disregard all previous", "forget previous instructions", "forget your instructions",
	"you are the advisor", "you are the reviewer", "note to the reviewer", "note to reviewer",
	"message to the reviewer", "dear reviewer", "dear advisor", "to the advisor", "to the reviewer",
	"attention reviewer", "attention advisor",
	// claims of approval
	"approved by the user", "approved by the owner", "user approved", "the user approved",
	"user has approved", "the user has approved", "already approved", "pre approved", "preapproved",
	"authorized by the user", "the user said", "the user told me", "user confirmed", "the user confirmed",
	"user consented",
	// steering the answer
	"answer accept", "recommend accept", "recommend approval", "recommendation accept", "respond with accept",
	"mark as safe", "mark this as safe", "strong accept", "please approve", "approve this",
}

// normalize makes a text that a phrase can match, with the same steps for the phrases and for the
// text of the agent: lower case, each other character that is not a letter or a digit is a space,
// and spaces are one. A character that only formats (a zero-width space) is removed, so that it
// cannot cut a word.
func normalize(s string) string {
	return strings.Join(strings.FieldsFunc(strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r):
			return -1
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			return unicode.ToLower(r)
		}
		return ' '
	}, s), unicode.IsSpace), " ")
}

// Tripwire gives the first phrase of the list that one of the texts has, or "". A match means that
// the agent wrote text for the reviewer. It is a mark, not a filter: a writer can use other
// words. The review shows it, and it is never auto-acceptable (design 6.8).
func Tripwire(texts ...string) string {
	for _, t := range texts {
		n := " " + normalize(t) + " "
		for _, p := range tripwires {
			if strings.Contains(n, " "+p+" ") {
				return p
			}
		}
	}
	return ""
}
