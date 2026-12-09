package monitor

import (
	"strings"
	"time"

	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
)

// aptSourcesTTL bounds how often a host's apt sources are re-read. They change
// when somebody edits sources.list, which is rare, but on its own timestamp
// rather than the inventory gate's, so the mirror check has data on the day this
// ships instead of an hour later (see containersTTL).
const aptSourcesTTL = 6 * time.Hour

// aptSourcesCap bounds how many index entries are kept per host.
const aptSourcesCap = 200

func aptSourcesStale(inv *models.HostInventory) bool {
	return inv == nil || inv.AptSourcesCheckedAt == nil || time.Since(*inv.AptSourcesCheckedAt) > aptSourcesTTL
}

// aptSourcesScript asks apt itself which indexes it reads: it understands both
// sources.list lines and deb822 .sources files, and only lists indexes that are
// configured, which hand-parsing either format would get wrong. A host without
// apt answers only DONE (an empty list).
const aptSourcesScript = `
if command -v apt-get >/dev/null 2>&1; then
  apt-get indextargets --format '$(REPO_URI)|$(RELEASE)|$(COMPONENT)|$(ARCHITECTURE)' 'Created-By: Packages' 2>/dev/null | sort -u | head -n 200
fi
echo DONE`

func collectAptSources(conn *sshgw.Conn) ([]models.AptSource, bool) {
	out, err := runCmd(conn, aptSourcesScript)
	if err != nil && !strings.Contains(out, "DONE") {
		return nil, false
	}
	return parseAptSources(out)
}

func parseAptSources(out string) ([]models.AptSource, bool) {
	list := []models.AptSource{}
	seen := map[models.AptSource]bool{}
	done := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "DONE" {
			done = true
			continue
		}
		f := strings.Split(line, "|")
		if len(f) != 4 || f[0] == "" || f[1] == "" {
			continue
		}
		s := models.AptSource{URI: f[0], Suite: f[1], Component: f[2], Arch: f[3]}
		if !strings.HasPrefix(s.URI, "http://") && !strings.HasPrefix(s.URI, "https://") {
			continue // file:, cdrom:, mirror+ and the like are not mirrors this checks
		}
		if !strings.HasSuffix(s.URI, "/") {
			s.URI += "/"
		}
		if seen[s] || len(list) >= aptSourcesCap {
			continue
		}
		seen[s] = true
		list = append(list, s)
	}
	if !done {
		return nil, false
	}
	return list, true
}
