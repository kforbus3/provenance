package detections

import (
	"os"
	"strings"
	"testing"
)

// The playbook carries its own copy of the scanner. A fix made only in filescan.py
// would pass every test and reach no host.
func TestPlaybookCarriesTheCurrentScanner(t *testing.T) {
	const dir = "../../../deploy/detections/"
	src, err := os.ReadFile(dir + "filescan.py")
	if err != nil {
		t.Skip("deploy/ is not part of this checkout")
	}
	pb, err := os.ReadFile(dir + "install-filescan.yml")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(string(src), "\n"), "\n") {
		if l != "" {
			b.WriteString("          " + l)
		}
		b.WriteString("\n")
	}
	if !strings.Contains(string(pb), b.String()) {
		t.Error("install-filescan.yml is out of date: run deploy/detections/build.py")
	}
}
