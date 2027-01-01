package approval

import (
	"context"
	"errors"
	"slices"

	"github.com/pasteless-dev/pasteless/internal/login"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// createOrg does the steps 1 and 2 of ADR 0067 for an accepted item `create`: it builds version
// 1 of an organization with the signer as the only member, and keeps it with a record that says
// which server claims it. The claim is in settleOrgs.
func (u *UI) createOrg(l *link, itemID, label string) {
	v1, err := keyring.NewOrgKeyring(u.id.Device.Signer(), u.id.UserRef(), label, u.id.User.Latest().Name)
	var org *keyring.OrgChain
	if err == nil {
		org, err = keyring.NewOrgChain(v1, u.id.Lookup)
	}
	if err == nil {
		err = u.st.SaveOrgChain(org)
	}
	if err == nil {
		err = u.st.SavePendingOrg(org.Pin(), store.PendingOrg{Server: l.e.ServerHost(), Label: label, Item: itemID})
	}
	if err != nil {
		u.printf("I could not create the organization %s: %v\n", safe(label), err)
	}
}

// settleOrgs claims each organization that waits (ADR 0067, steps 3 and 4). It returns the changes
// `add org` for the user keyring of the organizations that the server knows, and the pins whose
// record the caller drops when it has signed them. A refusal of the server ends the organization.
// Any other failure leaves the record for the next start.
func (u *UI) settleOrgs() (ch []keyring.UserChange, done []protocol.Hash) {
	pending, err := u.st.PendingOrgs()
	if err != nil {
		u.printf("I could not read the organizations that wait: %v\n", err)
		return nil, nil
	}
	orgs := append([]keyring.OrgRef(nil), u.id.User.Latest().Orgs...)
	for _, pin := range sortedPins(pending) {
		p := pending[pin]
		org, err := u.st.LoadOrgChain(pin, u.id.Lookup)
		if err == nil {
			err = login.ClaimOrg(context.Background(),
				login.Options{Server: p.Server, Client: u.o.HTTPClient, Out: u.o.Out}, u.id, org)
		}
		switch {
		case errors.Is(err, login.ErrRefused):
			u.printf("The server %s refused the organization %s: %v\n", p.Server, safe(p.Label), err)
			err = u.st.DropPendingOrg(pin, true)
		case err != nil:
			u.printf("I could not claim the organization %s at %s: %v\nI try again at the next start.\n", safe(p.Label), p.Server, err)
			continue
		case slices.ContainsFunc(orgs, func(o keyring.OrgRef) bool { return o.Pin == pin }):
			err = u.st.DropPendingOrg(pin, false)
		default:
			c := keyring.LabelOrgs([]keyring.UserChange{{Add: "org", Pin: pin, Name: p.Label}}, orgs)
			orgs = append(orgs, keyring.OrgRef{Pin: pin, Name: c[0].Name})
			ch = append(ch, c...)
			done = append(done, pin)
		}
		if err != nil {
			u.printf("I could not update the record of the organization %s: %v\n", safe(p.Label), err)
		}
	}
	return ch, done
}

func sortedPins(m map[protocol.Hash]store.PendingOrg) []protocol.Hash {
	var out []protocol.Hash
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
