package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Proposals of keyring changes (ADR 0063).
const (
	// TypeProposalReject is the payload type of the message that a device signs
	// to reject items of a proposal.
	TypeProposalReject = "application/vnd.pasteless.proposal-reject.v1+json"

	MaxProposal       = 64 << 10 // bytes of a proposal
	MaxProposalItems  = 50
	MaxProposalReason = 500 // bytes
	maxItemID         = 64  // bytes
)

// Proposal is what a server suggests for a keyring. A relay keeps its text and
// does not read it. A client does not trust it: it uses only the changes.
type Proposal struct {
	Base    ProposalBase   `json:"base"`
	Items   []ProposalItem `json:"items"`
	Expires time.Time      `json:"expires"`
}

// ProposalBase is the head of the keyring that the server used.
type ProposalBase struct {
	Version int  `json:"version"`
	Hash    Hash `json:"hash"`
}

// ProposalItem is one or more changes that go together. Changes is a JSON list in the
// encoding of the versions of the keyring (ADR 0006). Each item applies alone on the base. An
// item of a user keyring can instead ask the signer to create an organization with the name
// in Create, and then it has no changes (ADR 0067).
type ProposalItem struct {
	ID      string          `json:"id"`
	Changes json.RawMessage `json:"changes,omitempty"`
	Create  *string         `json:"create,omitempty"`
	Reason  string          `json:"reason"`
}

// ReasonTooLong says whether a client must show the item as invalid.
func (i *ProposalItem) ReasonTooLong() bool { return len(i.Reason) > MaxProposalReason }

// ParseProposal reads the text of a proposal strictly. It does not check the changes.
func ParseProposal(text string) (*Proposal, error) {
	if len(text) > MaxProposal {
		return nil, errors.New("proposal: too large")
	}
	var p Proposal
	if err := Decode([]byte(text), &p); err != nil {
		return nil, err
	}
	if p.Base.Version < 1 || !p.Base.Hash.valid() {
		return nil, errors.New("proposal: bad base")
	}
	if err := checkUTC("proposal: expires", p.Expires); err != nil {
		return nil, err
	}
	if len(p.Items) == 0 || len(p.Items) > MaxProposalItems {
		return nil, errors.New("proposal: 1 to 50 items")
	}
	seen := map[string]bool{}
	for _, it := range p.Items {
		if err := checkName("proposal: id", it.ID, maxItemID); err != nil {
			return nil, err
		}
		if seen[it.ID] {
			return nil, fmt.Errorf("proposal: id %q twice", it.ID)
		}
		seen[it.ID] = true
		if (len(it.Changes) == 0) == (it.Create == nil) {
			return nil, errors.New("proposal: an item has changes or a name to create, and not both")
		}
	}
	return &p, nil
}

// Expired says whether the proposal ended, by the clock of the caller.
func (p *Proposal) Expired(now time.Time) bool { return !now.Before(p.Expires) }

// ProposalReject says that the signer rejects these items of the proposal of a keyring. It
// has no effect on the keyring. It is advice to the server.
type ProposalReject struct {
	Pin Hash     `json:"pin"`
	IDs []string `json:"ids"`
}

func (*ProposalReject) PayloadType() string { return TypeProposalReject }

func (r *ProposalReject) Validate() error {
	if !r.Pin.valid() {
		return errors.New("proposal-reject: bad pin")
	}
	if len(r.IDs) == 0 || len(r.IDs) > MaxProposalItems {
		return errors.New("proposal-reject: 1 to 50 ids")
	}
	for _, id := range r.IDs {
		if err := checkName("proposal-reject: id", id, maxItemID); err != nil {
			return err
		}
	}
	return nil
}

// ProposalFrame is the question `proposal` (no Proposal), and its answer. The
// answer has no Proposal when the relay has none.
type ProposalFrame struct {
	Pin      Hash   `json:"pin"`
	Proposal string `json:"proposal,omitempty"`
}

// RejectFrame carries a signed ProposalReject. Pin is a copy of the pin in the message.
type RejectFrame struct {
	Pin      Hash     `json:"pin"`
	Envelope Envelope `json:"envelope"`
}
