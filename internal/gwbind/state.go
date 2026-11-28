package gwbind

// StoredEntry is a verified entry together with its content hash.
type StoredEntry struct {
	Hash  string
	Entry *Entry
}

// Revoked reports whether agent (and, when given, bindingID) is revoked by
// the entries: some revoke names the agent, every agent, or that binding,
// and no admin lift names that revoke's content hash (R-C9). A lift of a
// lift or of an unknown hash has no effect.
func Revoked(entries []StoredEntry, agent, bindingID string) bool {
	lifted := map[string]bool{}
	for _, se := range entries {
		if se.Entry.Kind == KindLift {
			lifted[se.Entry.Lifts] = true
		}
	}
	for _, se := range entries {
		e := se.Entry
		if e.Kind != KindRevoke || lifted[se.Hash] {
			continue
		}
		if e.All || (e.Agent == agent && (e.BindingID == "" || e.BindingID == bindingID)) {
			return true
		}
	}
	return false
}

// ClearRequest returns the signing time (Unix ms) of the latest reload entry
// that names binding key key, or 0 when none does. The highest-seen serial
// per binding key lives in the shared counters store (R-V10), which this
// package does not own; its owner resets the key's highest-seen value when
// ClearRequest is newer than its last reset (R-V11, R-V35).
func ClearRequest(entries []StoredEntry, key string) int64 {
	var at int64
	for _, se := range entries {
		e := se.Entry
		if e.Kind == KindReload && e.ClearKey == key && e.ClearBefore > at {
			at = e.ClearBefore
		}
	}
	return at
}
