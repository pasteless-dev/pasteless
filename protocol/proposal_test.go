package protocol

import (
	"strings"
	"testing"
	"time"
)

const goodProposal = `{"base":{"version":2,"hash":"sha256:` +
	"1111111111111111111111111111111111111111111111111111111111111111" +
	`"},"items":[{"id":"a","changes":[{"remove":"device"}],"reason":"why"},{"id":"b","changes":[],"reason":""}],` +
	`"expires":"2026-12-25T00:00:00Z"}`

func TestParseProposal(t *testing.T) {
	p, err := ParseProposal(goodProposal)
	if err != nil {
		t.Fatal(err)
	}
	if p.Base.Version != 2 || len(p.Items) != 2 || p.Items[0].ID != "a" || string(p.Items[0].Changes) != `[{"remove":"device"}]` {
		t.Errorf("%+v", p)
	}
	if p.Expired(time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)) || !p.Expired(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)) {
		t.Error("expiry")
	}
	long := ProposalItem{Reason: strings.Repeat("a", MaxProposalReason+1)}
	if !long.ReasonTooLong() || (&ProposalItem{Reason: strings.Repeat("a", MaxProposalReason)}).ReasonTooLong() {
		t.Error("the limit of a reason")
	}
}

func TestParseProposalRefusals(t *testing.T) {
	items := func(n int) string {
		var l []string
		for i := range n {
			l = append(l, `{"id":"i`+strings.Repeat("x", i)+`","changes":[],"reason":""}`)
		}
		return strings.Join(l, ",")
	}
	for name, text := range map[string]string{
		"not json":                     "x",
		"unknown field":                strings.Replace(goodProposal, `{"base"`, `{"extra":1,"base"`, 1),
		"version 0":                    strings.Replace(goodProposal, `"version":2`, `"version":0`, 1),
		"bad hash":                     strings.Replace(goodProposal, `"sha256:1`, `"sha256:z`, 1),
		"local time":                   strings.Replace(goodProposal, `Z"`, `+01:00"`, 1),
		"no items":                     strings.Replace(goodProposal, goodProposal[strings.Index(goodProposal, `[{"id"`):strings.Index(goodProposal, `],"expires`)+1], `[]`, 1),
		"51 items":                     strings.Replace(goodProposal, goodProposal[strings.Index(goodProposal, `[{"id"`):strings.Index(goodProposal, `],"expires`)+1], `[`+items(51)+`]`, 1),
		"the same id":                  strings.Replace(goodProposal, `"id":"b"`, `"id":"a"`, 1),
		"an empty id":                  strings.Replace(goodProposal, `"id":"b"`, `"id":""`, 1),
		"no changes field":             strings.Replace(goodProposal, `"changes":[],`, ``, 1),
		"changes and a name to create": strings.Replace(goodProposal, `"changes":[],`, `"changes":[],"create":"acme",`, 1),
		"too large":                    goodProposal + strings.Repeat(" ", MaxProposal),
	} {
		if _, err := ParseProposal(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseProposal(`{"base":{"version":2,"hash":"sha256:` + strings.Repeat("1", 64) + `"},"items":[` + items(50) + `],"expires":"2026-12-25T00:00:00Z"}`); err != nil {
		t.Errorf("50 items: %v", err)
	}
}

// An item of a user keyring can ask for an organization: it has a name and no changes (ADR 0067).
func TestParseProposalCreate(t *testing.T) {
	text := strings.Replace(goodProposal, `"changes":[],`, `"create":"acme",`, 1)
	p, err := ParseProposal(text)
	if err != nil {
		t.Fatal(err)
	}
	if it := p.Items[1]; it.Create == nil || *it.Create != "acme" || len(it.Changes) != 0 || p.Items[0].Create != nil {
		t.Errorf("%+v", p.Items)
	}
}
