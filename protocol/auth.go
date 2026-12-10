package protocol

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"strings"
)

// The messages of the challenge and the login (ADR 0046).
const (
	TypeAuth  = "application/vnd.pasteless.auth.v1+json"
	TypeLogin = "application/vnd.pasteless.login.v1+json"

	// ChallengeBytes is the size of a challenge that a server makes. The text is
	// 2 * ChallengeBytes lowercase hex digits.
	ChallengeBytes = 32
	maxHost        = 253
)

// Auth proves that a client holds a key. The key signs it over the challenge
// of the server. Host is the host name that the client dials, from its own
// setting, so that a server cannot make a client sign the challenge of
// another server.
type Auth struct {
	Host      string `json:"host"`
	Challenge string `json:"challenge"`
	Role      Role   `json:"role"`
	Key       KeyID  `json:"key"`
}

func (*Auth) PayloadType() string { return TypeAuth }

func (a *Auth) Validate() error {
	if err := checkHost(a.Host); err != nil {
		return err
	}
	if err := checkChallenge(a.Challenge); err != nil {
		return err
	}
	switch a.Role {
	case RoleRequester, RoleRunner, RoleDevice, RoleAdvisor:
	default:
		return errors.New("auth: bad role")
	}
	return a.Key.Validate()
}

// Login asks the server to link a device key to an account. Sign is the full
// public key (ADR 0046, note). The server checks the signature with it, and checks
// that the id of the signer is the hash of it.
type Login struct {
	Host      string `json:"host"`
	Challenge string `json:"challenge"`
	Sign      SigKey `json:"sign"`
	Name      string `json:"name"`
}

func (*Login) PayloadType() string { return TypeLogin }

func (l *Login) Validate() error {
	if err := checkHost(l.Host); err != nil {
		return err
	}
	if err := checkChallenge(l.Challenge); err != nil {
		return err
	}
	if _, err := l.Sign.PublicKey(); err != nil {
		return errors.New("login: bad key")
	}
	return checkText("login: name", l.Name, MaxName, true)
}

// KeyID is the id of the key in Sign. A server checks that it is the id of the
// signer. The message must be valid.
func (l *Login) KeyID() KeyID { return l.Sign.ID() }

// NewLogin makes the message for a device key.
func NewLogin(host, challenge string, key *mldsa.PublicKey, name string) *Login {
	return &Login{Host: host, Challenge: challenge,
		Sign: NewSigKey(key), Name: name}
}

// checkHost accepts a lowercase host name, with a port if there is one. The
// spelling is exact, because both sides sign the same bytes.
func checkHost(h string) error {
	if h == "" || len(h) > maxHost {
		return errors.New("auth: bad host")
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune(".-:", c)) {
			return errors.New("auth: bad host")
		}
	}
	return nil
}

func checkChallenge(c string) error {
	if !isHex(c, 2*ChallengeBytes) {
		return errors.New("auth: the challenge is 64 lowercase hex digits")
	}
	return nil
}

// SignAuth signs the proof of a key for a challenge (ADR 0046, ADR 0049).
func SignAuth(signer crypto.Signer, host, challenge string, role Role) (Envelope, error) {
	pub, ok := signer.Public().(*mldsa.PublicKey)
	if !ok {
		return Envelope{}, errors.New("auth: the signer does not hold an ML-DSA key")
	}
	return SignMessage(&Auth{Host: host, Challenge: challenge, Role: role, Key: NewKeyID(pub)}, signer)
}
