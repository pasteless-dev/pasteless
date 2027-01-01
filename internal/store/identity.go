package store

import (
	"crypto/hpke"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io/fs"

	"github.com/pasteless-dev/pasteless/internal/policy"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Identity is what the approval UI has after the first start: the device key,
// the keyring of the user, and the keyring of the personal organization
// (design 5.9).
type Identity struct {
	Store  *Store
	Device *KeyPair
	User   *keyring.UserChain
	Org    *keyring.OrgChain
}

// ErrAlreadyStarted is returned by FirstStart when the keyring exists.
var ErrAlreadyStarted = errors.New("store: the first start is done already")

// PersonalOrgName is the name of the organization of one user.
const PersonalOrgName = "personal"

// FirstStart does what section 5.9 of the design says: it makes the device
// key, version 1 of the user keyring and version 1 of the personal
// organization keyring. Then it adds the personal organization to the user
// keyring (version 2). It writes them to the store.
func FirstStart(st *Store, userName, deviceName string) (*Identity, error) {
	if _, err := st.LoadSelf(); err == nil {
		return nil, ErrAlreadyStarted
	} else if !errors.Is(err, ErrNoSelf) {
		return nil, err
	}
	dev, err := CreateKey(st.DeviceKeyPath())
	if errors.Is(err, ErrExists) {
		// A device key without a keyring: an old first start that stopped. Use it.
		dev, err = ReadKey(st.DeviceKeyPath())
	}
	if err != nil {
		return nil, err
	}
	_, x := dev.PublicKeys()
	userV1, err := keyring.NewUserKeyring(dev.Signer(), x, userName, deviceName)
	if err != nil {
		return nil, err
	}
	user, err := keyring.NewUserChain(userV1)
	if err != nil {
		return nil, err
	}
	id := &Identity{Store: st, Device: dev, User: user}
	orgV1, err := keyring.NewOrgKeyring(dev.Signer(), id.UserRef(), PersonalOrgName, userName)
	if err != nil {
		return nil, err
	}
	id.Org, err = keyring.NewOrgChain(orgV1, id.Lookup)
	if err != nil {
		return nil, err
	}
	// The user trusts the personal organization: version 2 of the user keyring
	// lists it, so that a requester finds it (design 5.7). Version 1 of the
	// organization names version 1 of the user keyring, so it stays valid.
	userV2, err := user.Propose(dev.Signer(),
		keyring.UserChange{Add: "org", Pin: id.Org.Pin(), Name: PersonalOrgName})
	if err != nil {
		return nil, err
	}
	if err := user.Append(userV2); err != nil {
		return nil, err
	}
	// The chains first, then self.json: a stop in between leaves no self.json,
	// and the next start does this again with the same device key.
	if err := st.SaveUserChain(user); err != nil {
		return nil, err
	}
	if err := st.SaveOrgChain(id.Org); err != nil {
		return nil, err
	}
	if err := st.SaveSelf(Self{User: user.Pin(), PersonalOrg: id.Org.Pin()}); err != nil {
		return nil, err
	}
	return id, nil
}

// LoadIdentity loads the identity of a store that has done the first start.
// It verifies both chains from their pins.
func LoadIdentity(st *Store) (*Identity, error) {
	self, err := st.LoadSelf()
	if err != nil {
		return nil, err
	}
	dev, err := ReadKey(st.DeviceKeyPath())
	if err != nil {
		return nil, err
	}
	user, err := st.LoadUserChain(self.User)
	if err != nil {
		return nil, err
	}
	id := &Identity{Store: st, Device: dev, User: user}
	id.Org, err = st.LoadOrgChain(self.PersonalOrg, id.Lookup)
	if err != nil {
		return nil, err
	}
	if _, ok := user.Latest().Device(dev.KeyID()); !ok {
		return nil, errors.New("store: the device key is not a device of the user keyring")
	}
	return id, nil
}

// Lookup gives the user keyring of the user. The personal organization has
// no other member.
func (id *Identity) Lookup(pin protocol.Hash, version int) (*keyring.UserState, error) {
	if pin != id.User.Pin() {
		return nil, keyring.ErrUnknownUser
	}
	if s := id.User.State(version); s != nil {
		return s, nil
	}
	return nil, keyring.ErrUnknownUser
}

// UserRef names the user keyring and its latest version.
func (id *Identity) UserRef() protocol.KeyringRef {
	return protocol.KeyringRef{Pin: id.User.Pin(), Version: id.User.Version()}
}

// OrgRef names the personal organization keyring and its latest version.
func (id *Identity) OrgRef() protocol.KeyringRef {
	return protocol.KeyringRef{Pin: id.Org.Pin(), Version: id.Org.Version()}
}

// AddLocalRunner adds a runner whose key is in this store. The key signs the proof of ADR 0065.
// See AddRunner.
func (id *Identity) AddLocalRunner(name string, k *KeyPair) error {
	proof, err := keyring.Prove(k.Signer(), "runner", id.Org.Pin())
	if err != nil {
		return err
	}
	pub, x := k.PublicKeys()
	return id.AddRunner(name, pub, x, proof)
}

// AddLocalAdvisor adds an advisor whose key is in this store. The key signs the proof of ADR 0065.
// See AddAdvisor.
func (id *Identity) AddLocalAdvisor(name string, k *KeyPair) error {
	proof, err := keyring.Prove(k.Signer(), "advisor", id.Org.Pin())
	if err != nil {
		return err
	}
	pub, x := k.PublicKeys()
	return id.AddAdvisor(name, pub, x, proof)
}

// AddRunner adds a runner to the personal organization (design 5.9), and signs the default
// policy for its environment. The proof is the proof of the key (ADR 0065). The ID of the environment is the key ID of the runner (ADR 0048).
// The admin gives the name (ADR 0048). It can be empty. A name that is not valid, or that
// another runner has, is an error. It does nothing if this runner is in the keyring already.
func (id *Identity) AddRunner(name string, key *mldsa.PublicKey, x hpke.PublicKey, proof string) error {
	sk := protocol.NewSigKey(key)
	env := string(sk.ID())
	if _, ok := id.Org.Latest().RunnerKey(sk.ID()); ok {
		return id.ensurePolicy(env)
	}
	v, err := id.Org.Propose(id.Device.Signer(), id.UserRef(),
		keyring.OrgChange{Add: "runner", Key: sk, Enc: protocol.NewEncKey(x), Name: name, Proof: proof})
	if err != nil {
		return err
	}
	if err := id.Org.Append(v, id.Lookup); err != nil {
		return err
	}
	// The policy goes to the disk before the chain. A runner reads the chain to find its
	// key, and it needs the policy at once: if the chain came first, the runner could
	// start in the time between the two files, with no policy, and refuse every request.
	if err := id.ensurePolicy(env); err != nil {
		return err
	}
	return id.Store.SaveOrgChain(id.Org)
}

// AddAdvisor adds an advisor to the personal organization (ADR 0017, ADR 0044). It does
// nothing if this key is an advisor already. A name that another advisor has is an error.
func (id *Identity) AddAdvisor(name string, key *mldsa.PublicKey, x hpke.PublicKey, proof string) error {
	keyID := protocol.NewSigKey(key)
	if _, ok := id.Org.Latest().AdvisorKey(keyID.ID()); ok {
		return nil
	}
	v, err := id.Org.Propose(id.Device.Signer(), id.UserRef(),
		keyring.OrgChange{Add: "advisor", Key: keyID, Enc: protocol.NewEncKey(x), Name: name, Proof: proof})
	if err != nil {
		return err
	}
	if err := id.Org.Append(v, id.Lookup); err != nil {
		return err
	}
	return id.Store.SaveOrgChain(id.Org)
}

// ApplyUser signs a version of the user keyring with these changes, and keeps it (ADR 0063).
func (id *Identity) ApplyUser(changes []keyring.UserChange) error {
	v, err := id.User.Propose(id.Device.Signer(), changes...)
	if err != nil {
		return err
	}
	if err := id.User.Append(v); err != nil {
		return err
	}
	return id.Store.SaveUserChain(id.User)
}

// ApplyOrg signs a version of the keyring of an organization, where this user is an admin, and
// keeps it (ADR 0063, ADR 0053).
func (id *Identity) ApplyOrg(org *keyring.OrgChain, changes []keyring.OrgChange) error {
	v, err := org.Propose(id.Device.Signer(), id.UserRef(), changes...)
	if err != nil {
		return err
	}
	if err := org.Append(v, id.Lookup); err != nil {
		return err
	}
	return id.Store.SaveOrgChain(org)
}

// SetName sets the name of the runner of this environment ID in the
// personal organization (ADR 0038). An empty name removes it.
func (id *Identity) SetName(env, name string) error {
	r, ok := id.Org.Latest().RunnerKey(protocol.KeyID(env))
	if !ok {
		return fmt.Errorf("no runner has the ID %q in your keyring", env)
	}
	v, err := id.Org.Propose(id.Device.Signer(), id.UserRef(), keyring.OrgChange{Set: "name", Key: r.Key, Name: name})
	if err != nil {
		return err
	}
	if err := id.Org.Append(v, id.Lookup); err != nil {
		return err
	}
	return id.Store.SaveOrgChain(id.Org)
}

// ensurePolicy signs the default policy for env when the environment has no
// policy. It never replaces a policy: an admin changes a policy on purpose.
func (id *Identity) ensurePolicy(env string) error {
	_, _, err := id.Store.LoadPolicy(id.Org.Pin(), env)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return id.SignPolicy(policy.Default(env, id.UserRef(), id.OrgRef()))
}

// SignPolicy signs the policy with the device key and keeps it. The version
// of p must be higher than the version of the policy that is kept.
func (id *Identity) SignPolicy(p *policy.Policy) error {
	e, err := policy.Sign(p, id.Device.Signer())
	if err != nil {
		return err
	}
	if _, err := policy.Verify(e, id.Org, id.Lookup); err != nil {
		return err
	}
	return id.Store.SavePolicy(id.Org.Pin(), p.Env, p.Version, e)
}
