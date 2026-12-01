package redact

import "regexp"

// The rules of Pasteless, next to the rules of gitleaks. They find what tools print and what the
// rules of gitleaks do not know. Adapted from the redaction filter of ai-sandbox.
var ourRules = []ruleSpec{
	// A value after a key that ends in a sensitive word: only the value is the secret, so the key
	// stays readable.
	{ID: "kv-secret", Group: 1, Keywords: []string{"pass", "secret", "token", "key", "credential"}, Skip: plainValue,
		Regex: `(?i)\b[\w.-]*(?:passwords?|passwd|pass|secrets?|tokens?|api[_-]?keys?|private[_-]?keys?|secret[_-]?access[_-]?keys?|secret[_-]?keys?|access[_-]?keys?|signing[_-]?keys?|encryption[_-]?keys?|credentials?)["']?\s*[:=]\s*["']?([^\s"',;}]{4,})`},
	{ID: "bearer", Group: 1, Keywords: []string{"bearer"}, Regex: `(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})`},
	{ID: "sql-identified-by", Group: 1, Keywords: []string{"identified"}, Regex: `(?i)identified\s+by\s+'([^']+)'`},
	{ID: "url-password", Group: 1, Keywords: []string{"://"}, Regex: `://[^/\s:@]+:([^@\s]{3,})@`},
}

var plainRe = regexp.MustCompile(`(?i)^(true|false|null|none|yes|no|~)$|^[0-9.]+$|^[/~.$]`)

// plainValue is what the rule kv-secret matches and that is not a secret: a boolean, a number, a
// path, a reference to a variable.
func plainValue(v string) bool { return plainRe.MatchString(v) }
