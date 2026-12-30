package couldyou

import (
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// --on ORG/NAME finds ORG in the labels of the user keyring (design 4.11).
func TestOnOrganizationLabel(t *testing.T) {
	w := newWorld(t)
	w.runner.connect()
	user, orgs := w.id.User, []*keyring.OrgChain{w.id.Org}

	if tg, err := findRunner("personal/"+devEnv, user, orgs); err != nil || tg.Env != devEnv {
		t.Fatalf("%v %+v", err, tg)
	}
	if _, err := findRunner("personal/nowhere", user, orgs); err == nil || !strings.Contains(err.Error(), "unknown environment") {
		t.Errorf("a runner that the organization does not have: %v", err)
	}
	if _, err := findRunner("acme/"+devEnv, user, orgs); err == nil || !strings.Contains(err.Error(), `unknown organization "acme": the labels are personal`) {
		t.Errorf("an unknown label: %v", err)
	}
	// The runner is in the organization, but another organization has the label.
	other := []keyring.OrgRef{{Pin: protocol.Hash("sha256:" + strings.Repeat("0", 64)), Name: "acme"}}
	if _, err := orgByLabel("personal", other); err == nil {
		t.Error("a label that is not in the list")
	}
	two := []keyring.OrgRef{{Pin: other[0].Pin, Name: "acme"}, {Pin: protocol.Hash("sha256:" + strings.Repeat("1", 64)), Name: "acme"}}
	if _, err := orgByLabel("acme", two); err == nil || !strings.Contains(err.Error(), `2 organizations have the label "acme"`) {
		t.Errorf("a label that two organizations have: %v", err)
	}
	if pin, err := orgByLabel("acme", other); err != nil || pin != other[0].Pin {
		t.Errorf("%v %v", pin, err)
	}
}
