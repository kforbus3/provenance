package containerupdate

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/store"
)

// TestE2EPruneRemovesOnlyWhatNothingKeeps runs the real list and remove scripts
// against a real daemon, through the real parser and keep rules.
//
// The tags live in a repository made up for this test, so it can never remove
// an image the machine running it actually has. Most of them point at the SAME
// image, which is the case that matters: `docker rmi repo:tag` on an image with
// other tags only untags, even while a stopped container uses that tag -- so the
// in-use rule has to come from Provenance, not from Docker's refusal.
//
//	PROVENANCE_E2E_DOCKER=1 go test ./internal/containerupdate/ -run E2EPrune -v
func TestE2EPruneRemovesOnlyWhatNothingKeeps(t *testing.T) {
	e2eEnabled(t)
	ctx := context.Background()
	id := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	repo := "provenance-e2e-prune-" + id + "/app"
	other := "provenance-e2e-prune-" + id + "/other"

	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for _, base := range []string{"alpine:3.20", "alpine:3.21"} {
		if exec.Command("docker", "image", "inspect", base).Run() != nil {
			docker("pull", "-q", base)
		}
	}
	// X = alpine:3.20, Y = alpine:3.21, Z = an image of its own.
	for tag, base := range map[string]string{
		"old1": "alpine:3.20", "from": "alpine:3.20", "stopped": "alpine:3.20", "composed": "alpine:3.20",
		"old2": "alpine:3.21", "to": "alpine:3.21",
	} {
		docker("tag", base, repo+":"+tag)
	}
	docker("tag", "alpine:3.20", other+":old")
	build := exec.Command("docker", "build", "-q", "-t", repo+":old3", "-")
	build.Stdin = strings.NewReader("FROM alpine:3.20\nLABEL provenance.e2e=" + id + "\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building a distinct image: %v\n%s", err, out)
	}

	// A stopped container on a tag that shares its image with others.
	stopped := "provenance-e2e-prune-" + id
	docker("create", "--name", stopped, repo+":stopped", "true")

	// A compose project whose file names a tag no container runs (a profile that
	// is off), with one container so the file is findable from its labels.
	dir := t.TempDir()
	compose := fmt.Sprintf("services:\n  up:\n    image: %s:to\n    command: [\"sleep\", \"300\"]\n"+
		"  parked:\n    image: %s:composed\n    profiles: [off]\n", repo, repo)
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(compose), 0o644); err != nil {
		t.Fatal(err)
	}
	project := "provenance-e2e-prune-" + id
	up := exec.Command("docker", "compose", "-p", project, "up", "-d")
	up.Dir = dir
	if out, err := up.CombinedOutput(); err != nil {
		t.Fatalf("compose up: %v\n%s", err, out)
	}

	t.Cleanup(func() {
		down := exec.Command("docker", "compose", "-p", project, "down", "-t", "0")
		down.Dir = dir
		_ = down.Run()
		_ = exec.Command("docker", "rm", "-f", stopped).Run()
		for _, r := range []string{repo, other} {
			out, _ := exec.Command("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", r).Output()
			for _, ref := range strings.Fields(string(out)) {
				_ = exec.Command("docker", "rmi", "-f", ref).Run()
			}
		}
	})

	f, _, ids := fixture(1, store.UpdateRollout{})
	f.stacks[ids[0]] = nil
	e := New(f, &fakeDeployer{}, &realRunner{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rep := e.pruneOldImages(ctx, store.UpdateRollout{ID: uuid.New()}, ids[0],
		[]store.RolloutImage{{Repository: repo, FromTag: "from", ToTag: "to"}})

	sort.Strings(rep.Removed)
	want := []string{repo + ":old1", repo + ":old2", repo + ":old3"}
	if !reflect.DeepEqual(rep.Removed, want) || len(rep.NotRemoved) != 0 {
		t.Errorf("removed = %v, not removed = %v; want removed %v", rep.Removed, rep.NotRemoved, want)
	}
	left := docker("image", "ls", "--format", "{{.Tag}}", repo)
	got := strings.Fields(left)
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"composed", "from", "stopped", "to"}) {
		t.Errorf("tags left = %v, want [composed from stopped to]", got)
	}
	if exec.Command("docker", "image", "inspect", other+":old").Run() != nil {
		t.Errorf("%s:old was removed; another repository is not this rollout's business", other)
	}
	// Only where the daemon's data directory is on this machine: Docker Desktop
	// keeps it inside its VM, where df cannot see it. On a Linux host it is local.
	if root := docker("info", "--format", "{{.DockerRootDir}}"); root != "" {
		if _, err := os.Stat(root); err == nil && rep.FreedBytes < 0 {
			t.Errorf("freed bytes not reported although %s is local", root)
		}
	}
	if len(f.audits) != 1 || f.audits[0].Action != "container.images_pruned" {
		t.Errorf("audits = %+v", f.audits)
	}
}
