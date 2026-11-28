package bindtest

import "testing"

func TestFixture(t *testing.T) {
	t.Parallel()
	a, b := New("a"), New("b")
	if a.Config.DeploymentID == b.Config.DeploymentID || a.Config.AdminKeySHA256 == b.Config.AdminKeySHA256 {
		t.Fatal("labels must give separate deployments")
	}
	if a.AdminSigner().Person != "admin" || !a.AdminSigner().Admin || a.Person("rev-1").Admin {
		t.Fatal("signers")
	}
	if len(Key("x")) == 0 || a.Policy.Agents["agent-2"] == nil {
		t.Fatal("key or policy")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("bad policy did not panic")
		}
	}()
	mustParse([]byte("{"))
}
