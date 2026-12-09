package backup

import (
	"encoding/json"
	"testing"
)

// The settings page that predates off-box copies saves {enabled, intervalHours,
// retentionCount}. Decoding that into the full Policy would zero the copy target
// on every save -- switching off the off-box copies from a form that does not
// show them.
func TestAPolicySaveWithoutOffsiteKeepsTheStoredTarget(t *testing.T) {
	stored := Policy{Enabled: true, IntervalHours: 24, RetentionCount: 7,
		Offsite: OffsitePolicy{Enabled: true, HostID: "h1", Path: "/mnt/p03/prov", Keep: 14}}
	var in policyInput
	if err := json.Unmarshal([]byte(`{"enabled":true,"intervalHours":12,"retentionCount":5}`), &in); err != nil {
		t.Fatal(err)
	}
	got := mergePolicy(stored, in)
	if got.IntervalHours != 12 || got.RetentionCount != 5 || got.Offsite != stored.Offsite {
		t.Fatalf("merged = %+v", got)
	}
	if err := json.Unmarshal([]byte(`{"enabled":true,"intervalHours":12,"retentionCount":5,"offsite":{"enabled":false}}`), &in); err != nil {
		t.Fatal(err)
	}
	if got = mergePolicy(stored, in); got.Offsite.Enabled {
		t.Fatalf("an explicit offsite section was ignored: %+v", got)
	}
}
