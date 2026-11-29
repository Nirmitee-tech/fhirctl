//go:build slow

package gwrun

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/gwserve"
	"github.com/Nirmitee-tech/fhirctl/internal/inboxd"
)

// The slow suite's revoke trials (milestone 1 done-when: 1,000 stdio revoke
// trials). Each trial binds, reads, revokes that binding and checks that the
// very next call is refused. Any trial where a call after a revoke returns
// data fails the run. FHIRCTL_SLOW_TRIALS changes the count (default 1000).
// Run: go test -tags slow -run TestRevokeTrials ./internal/gwrun
func TestRevokeTrials(t *testing.T) {
	n := 1000
	if v, err := strconv.Atoi(os.Getenv("FHIRCTL_SLOW_TRIALS")); err == nil && v > 0 {
		n = v
	}
	r := newRig(t)
	g, _ := r.open(t)
	g.Log = &memLog{}
	g.Shared = nil
	agent := fixedCaller{gwcore.Caller{UID: 4001, Username: agentUser, Launcher: "socket"}}
	l := inboxd.Layout{State: r.state}
	start := time.Now()
	var worst time.Duration
	for i := 0; i < n; i++ {
		now := time.Now()
		// inboxd would write its heartbeat every few seconds.
		os.Chtimes(l.Heartbeat(), now, now)
		b, bd, err := gwbind.SignBinding(r.fx.Person("binder-x"), r.fx.Config, r.fx.Policy,
			gwbind.BindRequest{Agent: "agent-1", OSUser: agentUser, Person: "binder-x", Patients: []string{"p1"}, Life: time.Hour}, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		drop(t, l.BindingStore(), b)
		if ans := mcpSession(t, g, agent, readP1); !strings.Contains(ans, "female") {
			t.Fatalf("trial %d bound read: %s", i, ans)
		}
		e, _, err := gwbind.SignEntry(r.fx.Person("rev-1"), r.fx.Config, r.fx.Policy,
			gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1", BindingID: bd.ID}, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		drop(t, l.RevokeStore(), e)
		ans := mcpSession(t, g, agent, readP1)
		if d := time.Since(t0); d > worst {
			worst = d
		}
		if strings.Contains(ans, "female") || !strings.Contains(ans, gwserve.MsgRevoked) {
			t.Fatalf("trial %d: data after revoke: %s", i, ans)
		}
	}
	t.Log(fmt.Sprintf("%d revoke trials, all refused after the revoke; slowest revoke-to-refusal session %v; total %v", n, worst, time.Since(start)))
}
