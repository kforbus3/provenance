package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// summaryShells are the shells a managed host may run the scan script under:
// sess.Run hands the script to the account's LOGIN shell, and Debian's useradd
// defaults that to /bin/sh = dash. Missing shells are skipped, but at least one
// must exist or the test proves nothing.
var summaryShells = []string{"dash", "sh", "bash", "busybox"}

// runSummary executes scanSummaryScript exactly as embedded in scanScript, with
// $R pointing at a results file holding the given XML ("" = no file at all).
func runSummary(t *testing.T, shell, resultsXML string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	r := filepath.Join(dir, "scan")
	if resultsXML != "" {
		if err := os.WriteFile(r+"-results.xml", []byte(resultsXML), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := "R='" + r + "'\n" + scanSummaryScript
	var cmd *exec.Cmd
	if shell == "busybox" {
		cmd = exec.Command(shell, "sh", "-c", script)
	} else {
		cmd = exec.Command(shell, "-c", script)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestScanSummaryUnderPOSIXShells reproduces the ids failure: a results file
// with ZERO <result>error</result> rows made `grep -c … || echo 0` yield "0\n0"
// (grep -c prints 0 AND exits 1), and $((ERR+OTH)) on that made dash abort the
// whole script with status 2 ("Illegal number"), so every scan of a host whose
// login shell is dash failed with "run oscap: Process exited with status 2".
// bash survived but dropped the OTHER line, so other_count was 0 everywhere.
func TestScanSummaryUnderPOSIXShells(t *testing.T) {
	if !strings.Contains(scanScript, scanSummaryScript) {
		t.Fatal("scanScript must embed scanSummaryScript verbatim, or this test checks dead code")
	}
	// sampleResults: 1 pass, 2 fail, 1 notapplicable, 0 error.
	cases := []struct {
		name, xml                string
		pass, fail, other, score string
	}{
		{"zero errors (the ids case)", sampleResults, "1", "2", "1", ""},
		{"no results file", "", "0", "0", "0", ""},
		{"notselected rules are outside the profile, not OTHER", strings.Replace(sampleResults, "</TestResult>",
			`<rule-result idref="x_unselected_1"><result>notselected</result></rule-result>
  <rule-result idref="x_unselected_2"><result>notselected</result></rule-result></TestResult>`, 1),
			"1", "2", "1", ""},
		{"with score", strings.Replace(sampleResults, "</TestResult>",
			`<score system="urn:xccdf:scoring:default" maximum="100.000000">14.722221</score></TestResult>`, 1),
			"1", "2", "1", "14.722221"},
	}
	ran := 0
	for _, sh := range summaryShells {
		if _, err := exec.LookPath(sh); err != nil {
			continue
		}
		ran++
		for _, c := range cases {
			t.Run(sh+"/"+c.name, func(t *testing.T) {
				out, err := runSummary(t, sh, c.xml)
				if err != nil {
					t.Fatalf("summary script exited with %v under %s:\n%s", err, sh, out)
				}
				for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
					if !strings.Contains(line, "=") {
						t.Errorf("stray non key=value line %q (a doubled count?)\n%s", line, out)
					}
				}
				kv := parseKV(out)
				for k, want := range map[string]string{"PASS": c.pass, "FAIL": c.fail, "OTHER": c.other, "SCORE": c.score} {
					got, ok := kv[k]
					if !ok {
						t.Errorf("%s= line missing\n%s", k, out)
					} else if got != want {
						t.Errorf("%s = %q, want %q", k, got, want)
					}
				}
			})
		}
	}
	if ran == 0 {
		t.Skip("no POSIX shell found")
	}
}
