// Package bindtest builds a deployment for tests: a config, an admin key,
// binder and revoker keys, and a policy that lists them. Only tests import
// it.
package bindtest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Fixture is one test deployment.
type Fixture struct {
	Config      *signed.Config
	Policy      *policy.Policy
	PolicyBytes []byte
	Admin       ed25519.PrivateKey
	Keys        map[string]ed25519.PrivateKey // person ID -> key
}

// key derives a fixed key from a label, so fixtures are repeatable.
func key(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("bindtest " + label))
	return ed25519.NewKeyFromSeed(s[:])
}

// PolicyJSON is the policy text for the given person keys. agent-1 lists
// binder-x as its only binder, three persons, and revokers rev-1 and rev-2.
// agent-2 lists binder-x as binder and person, rev-2 as revoker, and
// bindable patients p1 and p2.
func PolicyJSON(keys map[string]ed25519.PrivateKey) []byte {
	person := func(id string) string {
		k := keys[id]
		pub := k.Public().(ed25519.PublicKey)
		return fmt.Sprintf(`%q: {"keys": [{"key_id": %q, "public_key": %q}]}`, id, signed.KeyID(pub), base64.StdEncoding.EncodeToString(pub))
	}
	return []byte(`{
  "format": "fhirctl.policy.v1",
  "serial": 1,
  "not_after": "2099-01-01T00:00:00Z",
  "persons": {
    ` + person("binder-x") + `,
    ` + person("binder-y") + `,
    ` + person("rev-1") + `,
    ` + person("rev-2") + `,
    "clinician-z": {}
  },
  "agents": {
    "agent-1": {
      "transport": "stdio",
      "persons": ["binder-x", "binder-y", "clinician-z"],
      "binders": ["binder-x"],
      "revokers": ["rev-1", "rev-2"],
      "read": {"Patient": {"fields": ["gender"], "search": ["_id"]}},
      "limits": {"max_per_call": 10}
    },
    "agent-2": {
      "transport": "stdio",
      "persons": ["binder-x"],
      "binders": ["binder-x"],
      "revokers": ["rev-2"],
      "bindable_patients": ["p1", "p2"],
      "read": {"Patient": {"fields": ["gender"], "search": ["_id"]}},
      "limits": {"max_per_call": 10}
    }
  }
}
`)
}

// New makes a fixture. label separates deployments (a different label is a
// different deployment ID and admin key).
func New(label string) *Fixture {
	f := &Fixture{Admin: key(label + " admin"), Keys: map[string]ed25519.PrivateKey{}}
	for _, p := range []string{"binder-x", "binder-y", "rev-1", "rev-2"} {
		f.Keys[p] = key(p) // person keys are shared across labels on purpose
	}
	id := sha256.Sum256([]byte("deployment " + label))
	f.Config = &signed.Config{Format: signed.ConfigFormat, DeploymentName: label,
		DeploymentID: hex.EncodeToString(id[:16]), AdminKeySHA256: signed.KeyID(f.Admin.Public().(ed25519.PublicKey))}
	f.PolicyBytes = PolicyJSON(f.Keys)
	f.Policy = mustParse(f.PolicyBytes)
	return f
}

func mustParse(b []byte) *policy.Policy {
	p, err := policy.Parse(b)
	if err != nil {
		panic(err)
	}
	return p
}

// AdminSigner is the admin key as a gwbind signer.
func (f *Fixture) AdminSigner() gwbind.Signer {
	return gwbind.Signer{Priv: f.Admin, Person: "admin", Admin: true}
}

// Person is a person key as a gwbind signer.
func (f *Fixture) Person(id string) gwbind.Signer {
	return gwbind.Signer{Priv: f.Keys[id], Person: id}
}

// Key returns a key that is in no policy.
func Key(label string) ed25519.PrivateKey { return key("stranger " + label) }
