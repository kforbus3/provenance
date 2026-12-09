package containerupdate

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/composefile"
	"github.com/kforbus3/provenance/backend/internal/hostexec"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Removing the image versions a rollout leaves behind.
//
// Every rollout pulls the new tag onto a host and nothing ever removed the old
// one. A GPU host that took every llama.cpp, vLLM, Open WebUI and Whisper update
// for three months held 75 images, 136 GB of them used by nothing, and its root
// disk crossed the low-space warning with nobody having put anything on it.
//
// So once a host has verified a rollout, the other tags of each repository that
// landed on it are removed. The rules are the ones an operator cleaning up by
// hand would use, and each one exists because the alternative breaks something:
//
//   - Only the repositories that landed, only on this host. An image the
//     rollout did not touch is not this feature's business.
//   - The new tag and the tag it replaced are kept. The previous version is what
//     a rollback during the soak and the 24-hour watch deploys, and pulling it
//     again at the moment something is broken is the wrong time to depend on a
//     registry. The NEXT rollout of the repository removes it.
//   - Every tag a compose file names is kept: Provenance's managed stacks, and
//     the files of every compose project with a container on the host, running
//     or stopped. A file can name a tag no container runs -- a profile that is
//     switched off, a service pinned and not yet redeployed -- and removing it
//     turns the next `up` into a pull.
//   - Every tag a container uses, running or stopped, is kept. `docker rmi`
//     refuses an image a container uses, but only while it is the image's LAST
//     tag: with a second tag it just untags, so the container's own reference
//     would vanish under it.
//   - A repository a compose file names through a variable ("${BUILD}") or by
//     digest alone is left completely alone on that host: which tag that file
//     needs cannot be known from here.
//   - Never --force. Docker's refusal is the last line of defence and it stays.
//
// Nothing here can fail or halt a rollout. The host is already verified when
// this runs; a tag that cannot be removed is recorded and left.

// prunable is one repository's keep-set on one host.
type prunable struct {
	repo   string          // familiar form; see familiar
	keep   map[string]bool // tags that stay
	unsafe string          // non-empty: why this repository is left alone here
}

// pruneTargets builds the keep-set for each repository that landed, from what
// the rollout and Provenance's own records say. What the host itself says is
// added by keepHostRefs once it has been read.
func pruneTargets(landed []store.RolloutImage, stacks []store.ContainerStack) map[string]*prunable {
	out := map[string]*prunable{}
	for _, im := range landed {
		repo := familiar(im.Repository)
		if repo == "" {
			continue
		}
		t := out[repo]
		if t == nil {
			t = &prunable{repo: repo, keep: map[string]bool{}}
			out[repo] = t
		}
		t.keep[im.ToTag] = true
		t.keep[im.FromTag] = true
	}
	for i := range stacks {
		// Disabled stacks too: a stack switched off is still a file somebody
		// expects to be able to bring up.
		for _, raw := range composeImageRefs(stacks[i].Compose) {
			keepRef(out, raw)
		}
	}
	return out
}

// composeImageRefs returns the raw value of every "image:" line, unquoted and
// without a trailing comment, so a variable or a digest is still visible to
// keepRef. composefile.Images is not used because it drops exactly those.
func composeImageRefs(compose string) []string {
	var out []string
	for _, line := range strings.Split(compose, "\n") {
		if ref := imageLineRef(line); ref != "" {
			out = append(out, ref)
		}
	}
	return out
}

func imageLineRef(line string) string {
	_, value, ok := composefile.SplitImageLine(line)
	if !ok {
		return ""
	}
	ref, _ := composefile.SplitTrailingComment(value)
	_, bare := composefile.Unquote(strings.TrimSpace(ref))
	return strings.TrimSpace(bare)
}

// keepRef applies one image reference -- from a compose file or a container --
// to the keep-sets.
func keepRef(targets map[string]*prunable, raw string) {
	if raw == "" {
		return
	}
	if strings.Contains(raw, "$") {
		// "ghcr.io/x/app:${BUILD:-1.2}" or "${REGISTRY}/app:1.2": the tag (or the
		// repository) is decided at deploy time. Any repository whose name could
		// be in it is left alone.
		for _, t := range targets {
			if strings.Contains(raw, lastComponent(t.repo)) && t.unsafe == "" {
				t.unsafe = fmt.Sprintf("a compose file names it through a variable (%s)", raw)
			}
		}
		return
	}
	ref, digest, hasDigest := strings.Cut(raw, "@")
	repo, tag, ok := composefile.SplitRef(ref)
	if !ok {
		// No tag. "app" alone means app:latest; "app@sha256:…" means a digest
		// that may be reachable only through a tag this would remove.
		repo, tag = ref, "latest"
		if hasDigest {
			if t := targets[familiar(repo)]; t != nil && t.unsafe == "" {
				t.unsafe = fmt.Sprintf("a compose file pins it by digest only (@%s)", shortDigest(digest))
			}
			return
		}
	}
	if t := targets[familiar(repo)]; t != nil {
		t.keep[tag] = true
	}
}

// familiar reduces an image repository to the form `docker image ls` prints, so
// "docker.io/library/nginx", "library/nginx" and "nginx" are one repository.
func familiar(repo string) string {
	r := strings.TrimSpace(repo)
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/"} {
		r = strings.TrimPrefix(r, p)
	}
	if rest, ok := strings.CutPrefix(r, "library/"); ok && !strings.Contains(rest, "/") {
		r = rest
	}
	return r
}

func lastComponent(repo string) string {
	if i := strings.LastIndex(repo, "/"); i >= 0 {
		return repo[i+1:]
	}
	return repo
}

// listedImage is one repository:tag as the host's runtime lists it. ref keeps
// the runtime's own spelling, which is what has to be handed back to rmi.
type listedImage struct {
	repo string // familiar
	tag  string
	ref  string
}

// pruneListScript reads what pruning needs from the host in one round trip:
// every tagged image, the image of every container (running or stopped), and
// the image lines of the compose file of every project with a container.
//
// ::NOREFS:: means the container list could not be read. Without it there is
// no telling which tags are in use, so the host is not pruned at all.
func pruneListScript() string {
	return `
_rt=""
if command -v docker >/dev/null 2>&1; then _rt=docker
elif command -v podman >/dev/null 2>&1; then _rt=podman
fi
if [ -z "$_rt" ]; then echo "::NORUNTIME::"; exit 0; fi
echo "::PRUNELIST::"
$_rt image ls --format '{{.Repository}}	{{.Tag}}' 2>/dev/null | while IFS="	" read -r _r _t; do
  printf 'IMG\t%s\t%s\n' "$_r" "$_t"
done
if ! _ps=$($_rt ps -a --no-trunc --format '{{.Image}}	{{.Label "com.docker.compose.project.config_files"}}' 2>/dev/null); then
  echo "::NOREFS::"
  exit 0
fi
printf '%s\n' "$_ps" | while IFS="	" read -r _i _cf; do
  [ -n "$_i" ] && printf 'USE\t%s\n' "$_i"
done
printf '%s\n' "$_ps" | cut -f2 | tr ',' '\n' | sort -u | while read -r _f; do
  [ -n "$_f" ] && [ -r "$_f" ] || continue
  grep -E '^[[:space:]]*image:' "$_f" 2>/dev/null | while IFS= read -r _l; do
    printf 'REF\t%s\n' "$_l"
  done
done
echo "::ENDPRUNELIST::"
`
}

// parsePruneList reads pruneListScript's output. ok is false unless the whole
// list arrived: a truncated answer is not a list of what is in use.
func parsePruneList(out string) (images []listedImage, refs []string, ok bool) {
	_, body, found := strings.Cut(out, "::PRUNELIST::")
	if !found || strings.Contains(body, "::NOREFS::") {
		return nil, nil, false
	}
	body, _, found = strings.Cut(body, "::ENDPRUNELIST::")
	if !found {
		return nil, nil, false
	}
	for _, line := range strings.Split(body, "\n") {
		kind, rest, _ := strings.Cut(strings.TrimRight(line, "\r"), "\t")
		switch kind {
		case "IMG":
			repo, tag, _ := strings.Cut(rest, "\t")
			if repo == "" || repo == "<none>" || tag == "" || tag == "<none>" {
				continue
			}
			images = append(images, listedImage{repo: familiar(repo), tag: tag, ref: repo + ":" + tag})
		case "USE":
			refs = append(refs, strings.TrimSpace(rest))
		case "REF":
			if ref := imageLineRef(strings.TrimSpace(rest)); ref != "" {
				refs = append(refs, ref)
			}
		}
	}
	return images, refs, true
}

// pruneCandidates is the decision: the listed tags of each target repository
// that nothing keeps, in the runtime's own spelling, sorted.
func pruneCandidates(targets map[string]*prunable, images []listedImage) []string {
	var out []string
	seen := map[string]bool{}
	for _, im := range images {
		t := targets[im.repo]
		if t == nil || t.unsafe != "" || t.keep[im.tag] || seen[im.ref] {
			continue
		}
		seen[im.ref] = true
		out = append(out, im.ref)
	}
	sort.Strings(out)
	return out
}

// pruneRemoveScript removes each reference by name -- never by image ID, so an
// image with several tags only loses the ones named -- and reports each result
// and the space the filesystem gained.
func pruneRemoveScript(refs []string) string {
	quoted := make([]string, len(refs))
	for i, r := range refs {
		quoted[i] = shellQuote(r)
	}
	return `
_rt=""
if command -v docker >/dev/null 2>&1; then _rt=docker
elif command -v podman >/dev/null 2>&1; then _rt=podman
fi
if [ -z "$_rt" ]; then echo "::NORUNTIME::"; exit 0; fi
if [ "$_rt" = docker ]; then _root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null)
else _root=$(podman info --format '{{.Store.GraphRoot}}' 2>/dev/null); fi
_avail() { [ -n "$_root" ] && df -Pk "$_root" 2>/dev/null | awk 'NR==2 {print $4}'; }
_a0=$(_avail)
echo "::PRUNE::"
for _ref in ` + strings.Join(quoted, " ") + `; do
  if _o=$($_rt rmi "$_ref" 2>&1); then
    printf 'RM\tok\t%s\n' "$_ref"
  else
    printf 'RM\tno\t%s\t%s\n' "$_ref" "$(printf '%s' "$_o" | tr '\t\n' '  ' | cut -c1-200)"
  fi
done
_a1=$(_avail)
case "$_a0$_a1" in
  *[!0-9]*|"") ;;
  *) printf 'FREED\t%s\n' "$(( (_a1 - _a0) * 1024 ))" ;;
esac
echo "::ENDPRUNE::"
`
}

// pruneReport is what one host's prune did.
type pruneReport struct {
	Removed    []string // references removed (the tag, and the image if it was the last one)
	NotRemoved []string // "ref: why", usually a container still using it
	Skipped    []string // "repository: why" for repositories left alone
	FreedBytes int64    // -1 when the host could not say
}

func parsePruneRemove(out string, rep *pruneReport) {
	rep.FreedBytes = -1
	_, body, found := strings.Cut(out, "::PRUNE::")
	if !found {
		return
	}
	body, _, _ = strings.Cut(body, "::ENDPRUNE::")
	for _, line := range strings.Split(body, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		switch {
		case len(f) >= 3 && f[0] == "RM" && f[1] == "ok":
			rep.Removed = append(rep.Removed, f[2])
		case len(f) >= 3 && f[0] == "RM":
			why := "the runtime refused"
			if len(f) >= 4 && strings.TrimSpace(f[3]) != "" {
				why = strings.TrimSpace(f[3])
			}
			rep.NotRemoved = append(rep.NotRemoved, f[2]+": "+why)
		case len(f) == 2 && f[0] == "FREED":
			if n, err := strconv.ParseInt(strings.TrimSpace(f[1]), 10, 64); err == nil {
				if n < 0 {
					n = 0 // something else wrote to the disk meanwhile
				}
				rep.FreedBytes = n
			}
		}
	}
}

// SetPruneOldImages turns on removing old image versions after a verified
// rollout (PROV_ROLLOUT_PRUNE_OLD_IMAGES, on by default). Off unless set, so an
// engine built in a test does nothing a test did not ask for.
func (e *Engine) SetPruneOldImages(on bool) { e.pruneOld.Store(on) }

// pruneOldImages removes the other tags of every repository that landed on this
// host, keeping what the rules at the top of this file keep. It never returns an
// error: the host is already verified.
func (e *Engine) pruneOldImages(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID,
	landed []store.RolloutImage) pruneReport {
	rep := pruneReport{FreedBytes: -1}
	if len(landed) == 0 {
		return rep
	}
	// Read fresh: the rollout may have just rewritten or adopted a stack.
	stacks, err := e.store.ListStacks(ctx, &hostID)
	if err != nil {
		e.log.Warn("update rollout: not removing old images: could not read the host's stacks",
			"host", hostID, "err", err)
		return rep
	}
	h, err := e.store.GetHost(ctx, hostID)
	if err != nil {
		e.log.Warn("update rollout: not removing old images: could not read the host",
			"host", hostID, "err", err)
		return rep
	}
	targets := pruneTargets(landed, stacks)
	out, _, failed := e.run.RunScript(ctx, hostexec.Privileged(pruneListScript()), h)
	images, refs, ok := parsePruneList(out)
	if failed || !ok {
		e.log.Info("update rollout: not removing old images: could not read which images are in use",
			"host", hostID, "output", trimOutput(out))
		return rep
	}
	for _, ref := range refs {
		keepRef(targets, ref)
	}
	for _, t := range targets {
		if t.unsafe != "" {
			rep.Skipped = append(rep.Skipped, t.repo+": "+t.unsafe)
		}
	}
	sort.Strings(rep.Skipped)
	candidates := pruneCandidates(targets, images)
	if len(candidates) > 0 {
		out, _, _ = e.run.RunScript(ctx, hostexec.Privileged(pruneRemoveScript(candidates)), h)
		parsePruneRemove(out, &rep)
	}
	if len(rep.Removed) == 0 && len(rep.NotRemoved) == 0 && len(rep.Skipped) == 0 {
		return rep
	}
	e.log.Info("update rollout: removed old image versions",
		"host", h.Hostname, "removed", len(rep.Removed), "not_removed", len(rep.NotRemoved),
		"skipped", len(rep.Skipped), "freed_bytes", rep.FreedBytes)
	repos := make([]string, 0, len(targets))
	for repo := range targets {
		repos = append(repos, repo)
	}
	sort.Strings(repos)
	detail := map[string]any{
		"rollout":      r.ID.String(),
		"host":         h.Hostname,
		"repositories": repos,
		"removed":      nonNil(rep.Removed),
		"notRemoved":   nonNil(rep.NotRemoved),
		"skipped":      nonNil(rep.Skipped),
	}
	if rep.FreedBytes >= 0 {
		detail["freedBytes"] = rep.FreedBytes
	}
	if _, err := e.store.AppendAudit(ctx, models.AuditEvent{
		ActorName: "system", Action: "container.images_pruned",
		TargetKind: "host", TargetID: hostID.String(), Detail: detail,
	}); err != nil {
		e.log.Warn("update rollout: recording the image cleanup", "host", hostID, "err", err)
	}
	return rep
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
