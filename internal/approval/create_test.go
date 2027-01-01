package approval

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// claimServer answers the claim of an organization (ADR 0060) with a status that the test sets.
type claimServer struct {
	*httptest.Server
	status int
	claims []string
}

func newClaimServer(t *testing.T, status int) *claimServer {
	s := &claimServer{status: status}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/challenge":
			w.Write([]byte(`{"challenge":"` + strings.Repeat("ab", 32) + `","expires":"2027-01-01T00:00:00Z"}`))
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/orgs/"):
			s.claims = append(s.claims, strings.TrimPrefix(r.URL.Path, "/v1/orgs/"))
			w.WriteHeader(s.status)
			if s.status == http.StatusForbidden {
				w.Write([]byte(`{"code":"forbidden","text":"no"}`))
			}
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// createHarness is a proposal harness whose relay is a server.
func createHarness(t *testing.T, s *claimServer) *proposalHarness {
	h := newProposalHarness(t)
	h.link.e = relaynet.MustParseList(s.URL)[0]
	h.m.u.o.HTTPClient = s.Client()
	return h
}

func createItem(id, name string) protocol.ProposalItem {
	return protocol.ProposalItem{ID: id, Create: &name, Reason: "r"}
}

// An accepted item `create` builds version 1 of an organization, the server claims it, and the user
// keyring lists it with the label that the signer saw (ADR 0067).
func TestProposalCreatesAnOrganization(t *testing.T) {
	s := newClaimServer(t, http.StatusCreated)
	h := createHarness(t, s)
	user := h.id().User
	h.answer(user.Pin(), h.userProposal(proposalFar, createItem("1", "acme/prod"), createItem("2", "acme-prod")))
	h.key("c")
	h.mustContain("new organization acme-prod: you are the only admin")
	h.key("a")
	h.mustContain("new organization acme-prod-1: you are the only admin")
	h.key("a")
	orgs := h.id().User.Latest().Orgs
	if len(s.claims) != 2 || len(orgs) != 3 {
		t.Fatalf("claims %v, organizations %v", s.claims, orgs)
	}
	names := map[string]protocol.Hash{}
	for _, o := range orgs {
		names[o.Name] = o.Pin
		if o.Name == "personal" {
			continue
		}
		c, err := h.m.u.st.LoadOrgChain(o.Pin, h.id().Lookup)
		if err != nil || c.Pin() != o.Pin || !slices.Contains(s.claims, string(o.Pin)) || c.Version() != 1 || len(c.Latest().Members) != 1 {
			t.Errorf("organization %s: %v", o.Name, err)
		}
	}
	if names["acme-prod"] == "" || names["acme-prod-1"] == "" {
		t.Errorf("labels %v", names)
	}
	if p, _ := h.m.u.st.PendingOrgs(); len(p) != 0 {
		t.Errorf("records stay: %v", p)
	}
	if user.Version()+1 != h.id().User.Version() {
		t.Errorf("one version expected: %d -> %d", user.Version(), h.id().User.Version())
	}
}

// A refusal of the server ends the item: no organization, no record, no chain. A server that does not
// answer leaves the record, and the next start claims again.
func TestProposalCreateRefusedAndRetried(t *testing.T) {
	s := newClaimServer(t, http.StatusForbidden)
	h := createHarness(t, s)
	h.answer(h.id().User.Pin(), h.userProposal(proposalFar, createItem("1", "acme")))
	h.keys("c", "a")
	if p, _ := h.m.u.st.PendingOrgs(); len(p) != 0 || len(h.id().User.Latest().Orgs) != 1 || len(s.claims) != 1 {
		t.Fatalf("refused: %v %v %v", p, h.id().User.Latest().Orgs, s.claims)
	}
	if _, err := h.m.u.st.LoadOrgChain(protocol.Hash(s.claims[0]), h.id().Lookup); err == nil {
		t.Error("the chain of a refused organization stays")
	}

	s.status = http.StatusInternalServerError
	h.m.askProposals()
	h.round()
	h.answer(h.id().User.Pin(), h.userProposal(proposalFar, createItem("2", "acme")))
	h.keys("c", "a")
	p, _ := h.m.u.st.PendingOrgs()
	if len(p) != 1 || len(h.id().User.Latest().Orgs) != 1 {
		t.Fatalf("a failure: %v %v", p, h.id().User.Latest().Orgs)
	}
	// The server offers the same item again, and the user must not accept it twice: a second accept
	// would make a second organization.
	h.m.askProposals()
	h.round()
	h.answer(h.id().User.Pin(), "")
	h.answer(h.id().User.Pin(), h.userProposal(proposalFar, createItem("2", "acme")))
	h.key("c")
	h.mustContain("you accepted this item, and the server did not claim the organization yet")
	h.key("esc")
	// The next start: the server works.
	s.status = http.StatusCreated
	h.m.u.signAccepted(proposalAnswer{}, true, nil)
	if p, _ := h.m.u.st.PendingOrgs(); len(p) != 0 || len(h.id().User.Latest().Orgs) != 2 || !slices.ContainsFunc(h.id().User.Latest().Orgs, func(o keyring.OrgRef) bool { return o.Name == "acme" }) {
		t.Errorf("the retry: %v %v", p, h.id().User.Latest().Orgs)
	}
}

// Items that cannot work are not valid: a relay that is not a server, a proposal for the organization,
// a name that is too long.
func TestProposalCreateInvalid(t *testing.T) {
	s := newClaimServer(t, http.StatusCreated)
	h := createHarness(t, s)
	h.answer(h.id().User.Pin(), h.userProposal(proposalFar, createItem("1", strings.Repeat("x", 129))))
	h.key("c")
	h.mustContain("This item is not valid")
	h.key("esc")
	h.m.askProposals()
	h.round()
	h.answer(h.id().User.Pin(), "")
	h.answer(h.id().Org.Pin(), h.proposal(h.id().Org.Version(), h.id().Org.Head(), proposalFar, createItem("1", "acme")))
	h.key("c")
	h.mustContain("only a proposal for the user keyring")
	h.key("esc")
	h.m.askProposals()
	h.round()
	h.answer(h.id().Org.Pin(), "")
	h.link.e = relaynet.MustParseList("127.0.0.1:7777")[0]
	h.answer(h.id().User.Pin(), h.userProposal(proposalFar, createItem("1", "acme")))
	h.key("c")
	h.mustContain("only a server can claim")
}
