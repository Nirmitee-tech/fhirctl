package inboxd

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwbind/bindtest"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// signRaw signs a payload by hand, skipping gwbind's own sign checks. With a
// nil fixture it signs a binding with a key no policy lists.
func signRaw(t *testing.T, fx *bindtest.Fixture, v any) []byte {
	t.Helper()
	priv, typ, dep := bindtest.Key("raw"), signed.TypeBinding, bindtest.New("inboxd").Config.DeploymentID
	switch p := v.(type) {
	case *gwbind.Binding:
		priv = fx.Keys[p.Signer]
	case gwbind.Entry:
		priv, typ = fx.Keys[p.Signer], signed.TypeRevoke
	}
	body, _ := json.Marshal(v)
	out, err := signed.Sign(priv, typ, dep, body)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func signerKey(fx *bindtest.Fixture, person string) string {
	return signed.KeyID(fx.Keys[person].Public().(ed25519.PublicKey))
}
