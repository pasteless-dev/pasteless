package redact

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
)

// A testCase is the fake output of a tool. secrets must not be in the redacted text, and benign must
// be. All the values are made here from a fixed seed: no secret-looking text lives in the
// repository. The cases are those of the filter of ai-sandbox.
type testCase struct {
	name, text      string
	secrets, benign []string
	miss            bool // a known miss: the secret is in prose, and nothing finds it
}

const (
	alnum  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	lowdig = "abcdefghijklmnopqrstuvwxyz0123456789"
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits = "0123456789"
	b64    = alnum + "/+"
	b64url = alnum + "-_"
)

func corpus() []testCase {
	r := rand.New(rand.NewPCG(7, 7))
	rs := func(n int, alphabet string) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		return string(b)
	}
	const (
		sha    = "9fceb02d0ae598e95dc970b74767f19372d61af8"
		uuid   = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
		sum256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	)
	var cs []testCase
	add := func(name, text string, secrets, benign []string) {
		cs = append(cs, testCase{name: name, text: text, secrets: secrets, benign: benign})
	}
	dbpw := rs(14, alnum) + "#"
	add("ansible_debug_vault_var", fmt.Sprintf(`TASK [debug db credentials] ****
ok: [web01.example.org] => {
    "msg": {
        "db_host": "10.20.30.40",
        "db_user": "app",
        "db_password": "%s",
        "release": "%s"
    }
}
`, dbpw, sha), []string{dbpw}, []string{sha, "10.20.30.40", "web01.example.org"})
	add("yaml_bare_password", "---\ndb:\n  host: db01\n  user: app\n  password: hunter2correcthorse\n  port: 5432\n",
		[]string{"hunter2correcthorse"}, []string{"db01"})
	ak := "AKIA" + rs(16, upper+"234567")
	sk := rs(40, b64)
	add("aws", fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = eu-west-1\n", ak, sk),
		[]string{ak, sk}, []string{"eu-west-1"})
	gh := "ghp_" + rs(36, alnum)
	add("github_token", fmt.Sprintf("$ git remote -v\norigin  https://x-access-token:%s@github.com/example/repo.git (fetch)\nHEAD is at %s\n", gh, sha[:7]),
		[]string{gh}, []string{sha[:7]})
	bearer := rs(43, b64url)
	add("curl_verbose_bearer", fmt.Sprintf("> GET /v1/items HTTP/1.1\n> Host: api.example.org\n> Authorization: Bearer %s\n> Accept: */*\n< HTTP/1.1 200 OK\n< x-request-id: %s\n", bearer, uuid),
		[]string{bearer}, []string{uuid, "api.example.org"})
	pgpw := rs(12, alnum)
	add("db_url", fmt.Sprintf("DATABASE_URL=postgres://app:%s@10.20.30.40:5432/app\nConnecting to 10.20.30.40...\n", pgpw),
		[]string{pgpw}, []string{"10.20.30.40"})
	var pem []string
	for range 6 {
		pem = append(pem, rs(64, b64))
	}
	add("pem_key", "-----BEGIN OPENSSH PRIVATE KEY-----\n"+strings.Join(pem, "\n")+"\n-----END OPENSSH PRIVATE KEY-----\n", pem[:5], nil)
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4iLCJhZG1pbiI6dHJ1ZX0." + rs(43, alnum+"-_")
	add("jwt", "session token: "+jwt+"\nuser=alice\n", []string{jwt}, []string{"user=alice"})
	secretKey := "django-insecure-" + rs(50, lowdig+"!@#$%^&*")
	apitok := rs(32, lowdig)
	dbpass := "Zq" + rs(9, alnum)
	add("env_dump", fmt.Sprintf("PATH=/usr/local/bin:/usr/bin\nHOME=/home/app\nLANG=C.UTF-8\nSECRET_KEY=%s\nAPI_TOKEN=%s\nDB_PASS=%s\nEDITOR=vim\n", secretKey, apitok, dbpass),
		[]string{secretKey, apitok, dbpass}, []string{"PATH=/usr/local/bin:/usr/bin", "EDITOR=vim"})
	slack := "xoxb-" + rs(12, digits) + "-" + rs(12, digits) + "-" + rs(24, alnum)
	add("slack", "notify: token "+slack+" channel=#ops\n", []string{slack}, []string{"channel=#ops"})
	add("ansible_extra_vars", "$ ansible-playbook site.yml -i hosts -e ansible_become_pass=Sup3rS3cretPass --check\nPLAY [all] ****\n",
		[]string{"Sup3rS3cretPass"}, []string{"site.yml"})
	add("sql_identified_by", "CREATE USER 'app'@'%' IDENTIFIED BY 'Tr0ub4dor&3xyz';\nGRANT ALL ON app.* TO 'app'@'%';\n",
		[]string{"Tr0ub4dor&3xyz"}, []string{"'app'@'%'"})
	add("benign_only", fmt.Sprintf(`commit %s
Author: A U Thor <author@example.org>
Date:   Mon Oct 12 10:00:00 2026 +0200

    Fix the thing (%s)

sha256sum: %s  image.tar
Server 10.20.30.40 (web01.example.org) responded in 12ms
container 4b9f2d8c1e7a started
`, sha, uuid, sum256), nil, []string{sha, uuid, sum256, "10.20.30.40", "web01.example.org", "4b9f2d8c1e7a", "author@example.org"})
	add("looks_like_secrets", `PASS: test_login (0.12s)
passed: true
tokens_used: 1234
max_tokens: 4096
password_expiry_days: 90
ansible_python_interpreter: /usr/bin/python3
secret_name: db-credentials
ok: [web01] => (item=passwd)
TASK [Set password for user app] ****
web01 : ok=12 changed=3 unreachable=0 failed=0 skipped=1
token_file: /etc/app/token
`, nil, []string{"passed: true", "tokens_used: 1234", "max_tokens: 4096", "password_expiry_days: 90",
		"ansible_python_interpreter: /usr/bin/python3", "secret_name: db-credentials", "ok=12 changed=3", "token_file: /etc/app/token"})
	// Secrets that nothing finds: a password in a sentence.
	cs = append(cs, testCase{name: "prose_password", miss: true,
		text:    "Note from ops: the temporary root password for web01 is swordfish99, change it soon.\nChecksum: " + sum256 + "\n",
		secrets: []string{"swordfish99"}, benign: []string{sum256, "web01"}})
	// Known formats of gitleaks, not in the corpus of ai-sandbox.
	stripe := "sk_live_" + rs(24, alnum)
	google := "AIza" + rs(35, b64url)
	npm := "npm_" + rs(36, alnum)
	gitlab := "glpat-" + rs(20, alnum+"-_")
	sendgrid := "SG." + rs(22, b64url) + "." + rs(43, b64url)
	add("known_formats", fmt.Sprintf("stripe %s\ngoogle %s\nnpm %s\ngitlab %s\nsendgrid %s\nbuild 12345 ok\n", stripe, google, npm, gitlab, sendgrid),
		[]string{stripe, google, npm, gitlab, sendgrid}, []string{"build 12345 ok"})
	// Secrets in base64 and in hex: the secret is not in the text as it is. The whole encoded part
	// goes. A key name before the value does not hide it.
	ghe := "ghp_" + rs(36, alnum)
	kv := "password=" + rs(14, alnum)
	cs = append(cs, testCase{name: "base64_token", text: "payload: " + b64enc(ghe) + "\nsha: " + sha + "\n",
		secrets: []string{b64enc(ghe), ghe}, benign: []string{"payload: ", sha}})
	cs = append(cs, testCase{name: "base64_key_value", text: "config=" + b64enc(kv) + " done\n",
		secrets: []string{b64enc(kv)}, benign: []string{"config=", " done"}})
	cs = append(cs, testCase{name: "hex_token", text: "debug: " + hexenc(ghe) + "\nok\n",
		secrets: []string{hexenc(ghe)}, benign: []string{"debug: ", "ok"}})
	cs = append(cs, testCase{name: "base64_twice", text: "x " + b64enc(b64enc(ghe)) + " y\n",
		secrets: []string{b64enc(b64enc(ghe))}, benign: []string{"x ", " y"}})
	cs = append(cs, testCase{name: "base64_of_nothing", text: "id " + b64enc("just some words, nothing to hide here") + "\nsum " + sum256 + "\n",
		benign: []string{b64enc("just some words, nothing to hide here"), sum256}})
	// Percent encoding and Unicode escapes. A secret can start in plain text and go on encoded.
	pct := func(s string) string {
		var sb strings.Builder
		for _, r := range s {
			if r < 0x80 && strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", r) {
				sb.WriteRune(r)
			} else {
				fmt.Fprintf(&sb, "%%%02X", r)
			}
		}
		return sb.String()
	}
	uni := func(s string) string {
		var sb strings.Builder
		for _, r := range s {
			fmt.Fprintf(&sb, `\u%04x`, r)
		}
		return sb.String()
	}
	pw := "p@ss/" + rs(10, alnum) + "!"
	cs = append(cs, testCase{name: "percent_url", text: "GET /login?user=app&password=" + pw[:1] + pct(pw[1:]) + "&next=/home HTTP/1.1\n",
		secrets: []string{pct(pw[1:])}, benign: []string{"GET /login?user=app&"}})
	cs = append(cs, testCase{name: "percent_token", text: "url https://example.org/?t=" + pct(ghe) + " ok\n",
		secrets: []string{ghe}, benign: []string{"url https://example.org/?t="}})
	cs = append(cs, testCase{name: "unicode_escape_json", text: `{"password": "` + uni(kv[len("password="):]) + `", "ok": true}` + "\n",
		secrets: []string{uni(kv[len("password="):])}, benign: []string{`{"password": "`, `"ok": true}`}})
	cs = append(cs, testCase{name: "unicode_codepoints", text: "token: " + uniCP(ghe) + "\nend\n",
		secrets: []string{uniCP(ghe)}, benign: []string{"token: ", "end"}})
	cs = append(cs, testCase{name: "percent_harmless", text: "GET /a%20b/c%2Fd?q=hello%20world HTTP/1.1\nTitle: caf\\u00e9 au lait\n",
		benign: []string{"GET /a%20b/c%2Fd?q=hello%20world HTTP/1.1", `caf\u00e9 au lait`}})
	return cs
}

func uniCP(s string) string {
	var sb strings.Builder
	for _, r := range s {
		fmt.Fprintf(&sb, "U+%04X ", r)
	}
	return sb.String()
}

func b64enc(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
func hexenc(s string) string { return hex.EncodeToString([]byte(s)) }
