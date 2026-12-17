package protocol

import "errors"

// TypeClaim is the payload type of the claim of an organization (ADR 0060).
const TypeClaim = "application/vnd.pasteless.claim.v1+json"

// Claim asks a server to know an organization. A device key signs it over the
// challenge of the server. Host is the host name that the client dials, as for
// Auth. Pin is the pin of the organization.
type Claim struct {
	Host      string `json:"host"`
	Challenge string `json:"challenge"`
	Pin       Hash   `json:"pin"`
}

func (*Claim) PayloadType() string { return TypeClaim }

func (c *Claim) Validate() error {
	if err := checkHost(c.Host); err != nil {
		return err
	}
	if err := checkChallenge(c.Challenge); err != nil {
		return err
	}
	if !c.Pin.Valid() {
		return errors.New("claim: bad pin")
	}
	return nil
}

// ClaimBody is the body of `PUT /v1/orgs/<pin>` (ADR 0060). Org is version 1 of
// the organization chain. User is the user chain of the admin that signed it,
// from version 1.
type ClaimBody struct {
	Claim Envelope   `json:"claim"`
	Org   Envelope   `json:"org"`
	User  []Envelope `json:"user"`
}

// NewClaim makes the message for the organization with this pin.
func NewClaim(host, challenge string, pin Hash) *Claim {
	return &Claim{Host: host, Challenge: challenge, Pin: pin}
}
