package containerupdate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

const llama = "ghcr.io/ggml-org/llama.cpp"

// listed renders an `image ls` answer for one repository.
func listed(repo string, tags ...string) []listedImage {
	var out []listedImage
	for _, t := range tags {
		out = append(out, listedImage{repo: familiar(repo), tag: t, ref: repo + ":" + t})
	}
	return out
}

// The arrangement that filled a real host: a dozen old builds of one model server,
// some of them still meaningful to something.
func TestPruneRemovesOnlyTheTagsNothingKeeps(t *testing.T) {
	landed := []store.RolloutImage{{Repository: llama, FromTag: "b12973", ToTag: "b13004"}}
	stacks := []store.ContainerStack{{
		// A managed stack pinned to a tag no container runs: a profile switched off.
		Compose: "services:\n  coder:\n    image: " + llama + ":b12500 # parked\n",
	}}
	targets := pruneTargets(landed, stacks)
	for _, ref := range []string{
		llama + ":b12030",                   // a STOPPED container's image
		"ghcr.io/ggml-org/llama.cpp:b12723", // named by an unmanaged project's file
		"ghcr.io/open-webui/open-webui:v0.13.5",
	} {
		keepRef(targets, ref)
	}
	images := append(listed(llama, "b11541", "b12030", "b12500", "b12723", "b12949", "b12973", "b13004"),
		listed("ghcr.io/open-webui/open-webui", "v0.11.4", "v0.13.5")...)

	got := pruneCandidates(targets, images)
	want := []string{llama + ":b11541", llama + ":b12949"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("candidates = %v, want %v\n(kept: the new tag, the previous one, a stopped container's, "+
			"two compose-named ones; another repository is never touched)", got, want)
	}
}

func TestPruneLeavesARepositoryNamedThroughAVariableAlone(t *testing.T) {
	targets := pruneTargets([]store.RolloutImage{{Repository: llama, FromTag: "b12973", ToTag: "b13004"}}, nil)
	keepRef(targets, imageLineRef("    image: "+llama+":server-cuda-${QWEN4_BUILD:-b13004}"))

	if got := pruneCandidates(targets, listed(llama, "b11541", "b12973", "b13004")); len(got) != 0 {
		t.Errorf("removed %v from a repository a compose file names through a variable", got)
	}
	if !strings.Contains(targets[llama].unsafe, "variable") {
		t.Errorf("unsafe = %q, want a reason naming the variable", targets[llama].unsafe)
	}
}

func TestPruneLeavesADigestOnlyPinAlone(t *testing.T) {
	targets := pruneTargets([]store.RolloutImage{{Repository: "nginx", FromTag: "1.24", ToTag: "1.27"}}, nil)
	keepRef(targets, "nginx@sha256:0123456789abcdef0123456789abcdef")

	if got := pruneCandidates(targets, listed("nginx", "1.22", "1.24", "1.27")); len(got) != 0 {
		t.Errorf("removed %v although a file pins the repository by digest only", got)
	}
}

func TestPruneTreatsDockerHubSpellingsAsOneRepository(t *testing.T) {
	targets := pruneTargets([]store.RolloutImage{{
		Repository: "docker.io/library/nginx", FromTag: "1.24", ToTag: "1.27"}}, nil)
	keepRef(targets, "library/nginx:1.25") // a compose file spelling it another way
	keepRef(targets, "nginx")              // no tag: latest

	got := pruneCandidates(targets, listed("nginx", "1.22", "1.24", "1.25", "1.27", "latest"))
	if !reflect.DeepEqual(got, []string{"nginx:1.22"}) {
		t.Errorf("candidates = %v, want [nginx:1.22]", got)
	}
}

func TestPruneListIsTrustedOnlyWhenComplete(t *testing.T) {
	full := "::PRUNELIST::\nIMG\tnginx\t1.22\nIMG\t<none>\t<none>\nIMG\tnginx\t<none>\n" +
		"USE\tnginx:1.24\nREF\t    image: \"nginx:1.25\" # pinned\n::ENDPRUNELIST::\n\n[exit code 0]"
	images, refs, ok := parsePruneList(full)
	if !ok {
		t.Fatal("a complete list was not accepted")
	}
	if len(images) != 1 || images[0].ref != "nginx:1.22" {
		t.Errorf("images = %+v, want only nginx:1.22 (untagged entries are not tags)", images)
	}
	if !reflect.DeepEqual(refs, []string{"nginx:1.24", "nginx:1.25"}) {
		t.Errorf("refs = %v", refs)
	}
	for name, out := range map[string]string{
		"no container list": "::PRUNELIST::\nIMG\tnginx\t1.22\n::NOREFS::\n",
		"cut off":           "::PRUNELIST::\nIMG\tnginx\t1.22\n",
		"no runtime":        "::NORUNTIME::\n",
	} {
		if _, _, ok := parsePruneList(out); ok {
			t.Errorf("%s: accepted as a list of what is in use", name)
		}
	}
}

func TestPruneRemoveOutputIsRead(t *testing.T) {
	var rep pruneReport
	parsePruneRemove("::PRUNE::\nRM\tok\tnginx:1.22\nRM\tno\tnginx:1.21\tconflict: container abc is using it\n"+
		"FREED\t1048576\n::ENDPRUNE::\n\n[exit code 0]", &rep)
	if !reflect.DeepEqual(rep.Removed, []string{"nginx:1.22"}) ||
		len(rep.NotRemoved) != 1 || !strings.Contains(rep.NotRemoved[0], "container abc") ||
		rep.FreedBytes != 1048576 {
		t.Errorf("report = %+v", rep)
	}
}

// --- the engine ----------------------------------------------------------------

// pruneHost answers the engine's scripts like a host holding old nginx tags.
type pruneHost struct {
	mu      sync.Mutex
	list    string   // answer to the list script
	remove  string   // answer to the remove script
	removed []string // the remove scripts' bodies
	lists   int
}

func (p *pruneHost) runner() *fakeRunner {
	return &fakeRunner{respond: func(script string) (string, int, bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		switch {
		case strings.Contains(script, "::PRUNELIST::"):
			p.lists++
			return p.list, 0, false
		case strings.Contains(script, "::PRUNE::"):
			p.removed = append(p.removed, script)
			return p.remove, 0, false
		}
		return runningNew, 0, false
	}}
}

const nginxHostList = "::PRUNELIST::\n" +
	"IMG\tnginx\t1.20\nIMG\tnginx\t1.22\nIMG\tnginx\t1.24\nIMG\tnginx\t1.27\nIMG\tredis\t7.0\n" +
	"USE\tnginx:1.27\n" +
	"::ENDPRUNELIST::\n\n[exit code 0]"

func TestAVerifiedHostLosesItsOldTagsAndTheCleanupIsAudited(t *testing.T) {
	f, rid, ids := fixture(1, store.UpdateRollout{Canary: 1, BatchSize: 1})
	host := &pruneHost{list: nginxHostList,
		remove: "::PRUNE::\nRM\tok\tnginx:1.20\nRM\tok\tnginx:1.22\nFREED\t2048\n::ENDPRUNE::\n"}
	e := newEngine(f, &fakeDeployer{}, host.runner())
	e.SetPruneOldImages(true)
	e.Tick(context.Background())

	if h := f.hosts[rid][0]; h.State != store.UpdateHostVerified {
		t.Fatalf("host state = %q (%s), want verified", h.State, h.Error)
	}
	if len(host.removed) != 1 {
		t.Fatalf("remove scripts run = %d, want 1", len(host.removed))
	}
	script := host.removed[0]
	for _, ref := range []string{"'nginx:1.20'", "'nginx:1.22'"} {
		if !strings.Contains(script, ref) {
			t.Errorf("remove script does not remove %s:\n%s", ref, script)
		}
	}
	// The previous tag stays for a rollback; the new one is running; another
	// repository is not this rollout's business.
	for _, ref := range []string{"nginx:1.24", "nginx:1.27", "redis"} {
		if strings.Contains(script, ref) {
			t.Errorf("remove script touches %s:\n%s", ref, script)
		}
	}
	if strings.Contains(script, "rmi -f") || strings.Contains(script, "--force") {
		t.Errorf("removal is forced; the runtime's refusal is the last safety net:\n%s", script)
	}
	if len(f.audits) != 1 {
		t.Fatalf("audit events = %d, want 1", len(f.audits))
	}
	a := f.audits[0]
	if a.Action != "container.images_pruned" || a.TargetID != ids[0].String() ||
		!reflect.DeepEqual(a.Detail["removed"], []string{"nginx:1.20", "nginx:1.22"}) ||
		a.Detail["freedBytes"] != int64(2048) {
		t.Errorf("audit = %+v", a)
	}
}

func TestPruningIsOffUntilTurnedOn(t *testing.T) {
	f, rid, _ := fixture(1, store.UpdateRollout{Canary: 1, BatchSize: 1})
	host := &pruneHost{list: nginxHostList}
	newEngine(f, &fakeDeployer{}, host.runner()).Tick(context.Background())

	if f.hosts[rid][0].State != store.UpdateHostVerified {
		t.Fatalf("host not verified: %s", f.hosts[rid][0].Error)
	}
	if host.lists != 0 || len(host.removed) != 0 || len(f.audits) != 0 {
		t.Errorf("pruned with the setting off: lists=%d removes=%d audits=%d",
			host.lists, len(host.removed), len(f.audits))
	}
}

func TestATagTheRuntimeRefusesLeavesTheHostVerified(t *testing.T) {
	f, rid, _ := fixture(1, store.UpdateRollout{Canary: 1, BatchSize: 1})
	host := &pruneHost{list: nginxHostList,
		remove: "::PRUNE::\nRM\tno\tnginx:1.20\tconflict: unable to remove repository reference\n" +
			"RM\tok\tnginx:1.22\n::ENDPRUNE::\n"}
	e := newEngine(f, &fakeDeployer{}, host.runner())
	e.SetPruneOldImages(true)
	e.Tick(context.Background())

	if h := f.hosts[rid][0]; h.State != store.UpdateHostVerified || h.Error != "" {
		t.Errorf("host = %q %q: a cleanup that could not finish must not change the rollout's outcome",
			h.State, h.Error)
	}
	if len(f.audits) != 1 {
		t.Fatalf("audit events = %d, want 1", len(f.audits))
	}
	nr, _ := f.audits[0].Detail["notRemoved"].([]string)
	if len(nr) != 1 || !strings.Contains(nr[0], "nginx:1.20") {
		t.Errorf("notRemoved = %v", f.audits[0].Detail["notRemoved"])
	}
	if _, has := f.audits[0].Detail["freedBytes"]; has {
		t.Errorf("freedBytes recorded although the host did not report it")
	}
}

func TestAHostWhoseContainersCannotBeReadIsNotPruned(t *testing.T) {
	f, _, _ := fixture(1, store.UpdateRollout{Canary: 1, BatchSize: 1})
	host := &pruneHost{list: "::PRUNELIST::\nIMG\tnginx\t1.20\n::NOREFS::\n"}
	e := newEngine(f, &fakeDeployer{}, host.runner())
	e.SetPruneOldImages(true)
	e.Tick(context.Background())

	if host.lists != 1 {
		t.Fatalf("list scripts = %d, want 1", host.lists)
	}
	if len(host.removed) != 0 || len(f.audits) != 0 {
		t.Errorf("removed images without knowing which are in use: removes=%d audits=%d",
			len(host.removed), len(f.audits))
	}
}

func TestAHostWhereNothingLandedIsNotPruned(t *testing.T) {
	f, rid, ids := fixture(1, store.UpdateRollout{Canary: 1, BatchSize: 1})
	// Running something else entirely: the rollout skips this host.
	f.containers[ids[0]] = []models.Container{{Name: "db", Image: "redis:7.0", Repository: "redis", Tag: "7.0"}}
	f.stacks[ids[0]] = []store.ContainerStack{{ID: uuid.New(), HostID: ids[0], Enabled: true,
		Compose: "services:\n  db:\n    image: redis:7.0\n"}}
	host := &pruneHost{list: nginxHostList}
	e := newEngine(f, &fakeDeployer{}, host.runner())
	e.SetPruneOldImages(true)
	e.Tick(context.Background())

	if s := f.hosts[rid][0].State; s != store.UpdateHostSkipped {
		t.Fatalf("host state = %q, want skipped", s)
	}
	if host.lists != 0 || len(host.removed) != 0 {
		t.Errorf("pruned a host the rollout did not change: lists=%d removes=%d", host.lists, len(host.removed))
	}
}

// TestPruneRemoveScriptReportsWhatItDid runs the real remove script through
// /bin/sh against a stand-in runtime: one tag removed, one refused, and the
// free-space arithmetic that a host's dash has to agree with.
func TestPruneRemoveScriptReportsWhatItDid(t *testing.T) {
	bin := t.TempDir()
	root := t.TempDir()
	stub := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"  info) echo '" + root + "' ;;\n" +
		"  rmi) if [ \"$2\" = 'app:busy' ]; then echo 'Error: conflict: container 1a2b is using it' >&2; exit 1; fi; echo \"Untagged: $2\" ;;\n" +
		"esac\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", pruneRemoveScript([]string{"app:old", "app:busy", "it's:odd"}))
	cmd.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	var rep pruneReport
	parsePruneRemove(string(out), &rep)
	if !reflect.DeepEqual(rep.Removed, []string{"app:old", "it's:odd"}) {
		t.Errorf("removed = %v\n%s", rep.Removed, out)
	}
	if len(rep.NotRemoved) != 1 || !strings.Contains(rep.NotRemoved[0], "app:busy: Error: conflict") {
		t.Errorf("not removed = %v\n%s", rep.NotRemoved, out)
	}
	if rep.FreedBytes < 0 {
		t.Errorf("freed bytes not reported:\n%s", out)
	}
}
