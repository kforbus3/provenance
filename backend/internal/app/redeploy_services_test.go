package app

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every locally built service must be in the redeploy target, or its code never
// ships.
//
// builder-runner and dockerproxy were missing, and the failure is silent in the
// worst way: the fix is committed, the deploy reports success, and the old code
// keeps serving because nothing rebuilt it. A sidecar-cleanup fix was "deployed"
// to a container that had been running for 27 hours.
//
// The jump host is excluded deliberately — recreating it drops the overlay and
// takes every host offline — and redeploy-single says so itself.
func TestEveryBuiltServiceIsRedeployed(t *testing.T) {
	compose, err := os.ReadFile("../../../deploy/compose/docker-compose.yml")
	if err != nil {
		t.Skipf("compose file not readable from here: %v", err)
	}
	mk, err := os.ReadFile("../../../Makefile")
	if err != nil {
		t.Skipf("Makefile not readable from here: %v", err)
	}

	// Services that build an image from this repo.
	svc := regexp.MustCompile(`(?m)^  ([a-z0-9-]+):\s*$`)
	build := regexp.MustCompile(`(?m)^\s+build:`)
	lines := strings.Split(string(compose), "\n")
	current := ""
	built := map[string]bool{}
	for _, l := range lines {
		if m := svc.FindStringSubmatch(l); m != nil {
			current = m[1]
		}
		if build.MatchString(l) && current != "" {
			built[current] = true
		}
	}
	if len(built) == 0 {
		t.Fatal("found no services with a build stanza — the parse is wrong, not the compose file")
	}

	// The redeploy-single recipe specifically. Matching any `up -d --build` line
	// picks up `up-single`, which passes no service list at all (it rebuilds
	// everything), and the test then reads as "nothing is covered" — which is how
	// this test failed on a correct Makefile the first time it ran.
	// Every build line in the recipe: net-scanner has one of its own, with
	// --no-deps, because it shares the jump host's network namespace and a plain
	// `up` of it could recreate the jump host.
	var target, pull, prune string
	inTarget := false
	for _, l := range strings.Split(string(mk), "\n") {
		if strings.HasPrefix(l, "redeploy-single:") {
			inTarget = true
			continue
		}
		if inTarget {
			// The next target ends the recipe.
			if len(l) > 0 && l[0] != '\t' && l[0] != ' ' && strings.Contains(l, ":") {
				break
			}
			if strings.Contains(l, "up -d --build") {
				target += l + "\n"
			}
			if strings.Contains(l, "build --pull") {
				pull += l + "\n"
			}
			if strings.Contains(l, " prune") && !strings.HasPrefix(strings.TrimSpace(l), "@#") {
				prune += l + "\n"
			}
		}
	}
	// What each rebuild leaves behind is cleared, or the deploys fill the disk: six in
	// one evening took production from 33% to 18% free.
	if !strings.Contains(prune, "docker image prune") || !strings.Contains(prune, "docker builder prune") {
		t.Error("redeploy-single no longer prunes the images and build cache each rebuild leaves behind")
	}
	// And only those: -a/--all removes every image no container is running, which is
	// the :rollback tags and the imaging builders' images.
	if strings.Contains(prune, " -a") || strings.Contains(prune, "--all") {
		t.Error("redeploy-single prunes with -a/--all, which deletes the :rollback and builder images")
	}
	if target == "" {
		t.Fatal("redeploy-single has no `up -d --build` line — the recipe changed shape")
	}
	// The line that rebuilds net-scanner must not be able to recreate the jump host.
	for _, l := range strings.Split(target, "\n") {
		if strings.Contains(l, "net-scanner") && !strings.Contains(l, "--no-deps") {
			t.Error("net-scanner is redeployed without --no-deps: it depends on the jump host, so the " +
				"same command can recreate the jump host and take every host offline")
		}
	}

	for name := range built {
		if name == "jumphost" {
			continue // excluded on purpose; see redeploy-single
		}
		if !strings.Contains(target, name) {
			t.Errorf("%s builds an image from this repo but no redeploy target rebuilds it — "+
				"a fix to it would deploy silently as a no-op", name)
		}
		// Its base image is pulled first, or it keeps building on whatever copy
		// Docker cached the first time, OS fixes and all left out.
		if !strings.Contains(pull, name) {
			t.Errorf("%s is rebuilt by redeploy-single but its base image is not pulled first "+
				"(the `build --pull` line): its OS packages stay as old as the cached base", name)
		}
	}
}
