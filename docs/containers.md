# Containers

Provenance sees what containers each host runs, scans those images for known
vulnerabilities, holds the compose files that define them, and rolls image
updates out in stages.

That last part replaces a setup a lot of people have: a renovate bot watching
registries, a git repository holding compose files, and CI that deploys them.
This does the same job with one source of truth and one place to decide, because
the split version has a specific failure — the bot opens a merge request, nobody
reads it, and six months later nothing has been updated and everybody believes
it has.

## Nothing to set up

Provenance finds your compose projects by itself, wherever they are. Every
compose-managed container records its own project name and directory, so the
ordinary monitor sweep already knows — on one fleet that was sixteen projects
across seven hosts, living in `/home`, `/opt/stacks`, `/root`, `/data/compose` and
`/project`. There is no convention to follow, no path to configure, and nothing to
tell Provenance.

**Updates work without adopting anything.** A rebuild — the same tag republished,
which is most of the ongoing security work — is pulled and recreated in place,
using the host's own compose project. Provenance only needs a *copy* of a compose
file to change a **version**, and it takes one automatically at that point.

So the Managed stacks list being short, or empty, is not a backlog. It is the
normal state of a working deployment.

## What you see

The **Containers** screen has four tabs.

**Discovered** is every compose project on the fleet, whether or not Provenance
manages it. This is the answer to "what can I keep up to date here", and it is
true the moment Provenance is deployed.

**Managed stacks** is the compose files Provenance holds a copy of. Provenance holds the compose
file and writes a rendered copy to the host, so a stack keeps running when
Provenance does not — you lose the ability to change it, not to run it. Every
row shows two numbers: `revision` is what should be deployed, `deployedRevision`
is what the host last confirmed. A tool showing only the first would report
success for a deploy that never landed.

**Updates** is what the registries say is available for the images your hosts
are running.

**Rollouts** is what is being applied right now, and what happened.

## Two kinds of update

An image can be out of date in two different ways, and they need different
answers:

| | what it means |
|---|---|
| **a newer tag exists** | `nginx:1.24` is running; `1.27` has been published |
| **the tag moved** | `1.0.0` still, but rebuilt on a patched base image |

The second is the one a version comparison alone can never see. A base-image
security rebuild republishes the same version number, so a tool that compares
only version strings tells you that you are current while you run months-old
bytes. Provenance reports both, separately, and never collapses them into one
badge. On the Updates tab they read as **"1.27 available"** and **"rebuilt"**.

This is why every container's **digest** is recorded, not just its tag. A tag is
a label that moves; the digest is what is actually running.

## The ordering refuses to guess

Two tags are compared only when their prefix, their suffix and their component
count all match. So:

- `15-alpine` is never offered `16-bookworm` — a different base image is not an
  upgrade
- `v2` is never ordered against `release-3` — those are two numbering schemes,
  not two versions
- `1.2` is never ordered against `1.2.3`

A build counter (`-ls356` → `-ls372`) and a commit hash (searxng's
`2026.10.27-b5ed73fcb`) are not variants: they identify a build, so those tags
compare on their version. Several builds of one version told apart only by a hash
cannot be ordered by name, so Provenance offers the one `:latest` points at.

When tags cannot be ordered, the row reads **"cannot compare"** and says why. It
does **not** read "up to date". Silence there would be read as an answer, and it
would be the wrong one.

### A later release in another tag format

A refusal to update automatically is not a refusal to say. When nothing newer
exists in the running tag's format but a plainly later release exists in another,
the row reads **"12.4 — new tag format"**:

- the project changed how it numbers releases — jellyfin went from `10.11.11`
  to `12.4`, so no three-part tag will ever be newer
- a version inside the suffix moved — qbittorrent `5.2.3_v2.0.13-ls470` to
  `5.3.0_v2.1.2-ls485` when its bundled libtorrent did, or `-alpine3.24` to
  `-alpine4.0`
- the variant changed within the same major — `1.26-bookworm` to `1.28-trixie`
  once a base image stops being built. Only from one named variant to another: a
  bare tag such as `0.0.77` is the project's default build, and a suffixed tag such
  as `0.0.78-cpu` is a flavour published beside it (`-cpu`, `-amd`, `-alpine`,
  `-slim`), so it is never offered as the next release

These rows are shown by default and can be rolled out **from their own row**, with
a warning to read the release notes first. They are never part of **Update all**
and never counted as available updates: crossing any of these is a decision about
which line to be on. Prereleases and lone numbers (old build counters such as a
bare `158`) are never offered this way.

When an ordinary update exists as well, it stays the update, and the later line
is mentioned beside it ("also 12.4").

### Nothing hidden that cannot be vouched for

The Updates tab opens on **Only what can be upgraded**. That view keeps every row
Provenance cannot vouch for — **cannot compare**, **registry unavailable**,
**could not check**, **not checked yet** — because an empty list must never mean
"we do not know".

A container running an image **pinned by digest** (`repo@sha256:…`) has a row
reading **pinned by digest — not tracked**. A digest has no newer version, so
nothing can be offered for it; the row is there so the pin is not forgotten.
Replace the pin with a version tag to have it tracked again.

## How registries are asked

Directly over the registry HTTP API — no Docker daemon and no credential helper.
An anonymous bearer token is fetched per repository and cached for the pass, and
manifests are fetched with `HEAD`, so no manifest body is ever transferred.

Rate limits are the binding constraint. Docker Hub counts manifest requests per
IP, shared across every image your whole fleet runs, so:

- a pass checks at most 40 images
- a result stays good for 12 hours
- only the leader instance checks, in a multi-instance deployment

**Images built on the host are not asked about at all.** Docker records a
repository digest only for images it *pulled*, so a locally built one has none —
including this product's own containers. Asking a registry about such a name
resolves it to Docker Hub, where the repository does not exist and the answer is
a 401, which would read as "needs credentials" and send you to configure
credentials that cannot help. Those rows say **built locally** instead.

A registry that will not answer — private, offline, rate limited — is recorded
against *that image* and the pass continues. One private registry with no
credentials must not stop the fleet learning about everything else. The row says
which it was, because "needs credentials", "no such tag" and "rate limited" have
different answers.

Every image the fleet runs has a row here, whether or not a registry has been
asked about it yet. One that has not been asked reads **not checked yet** rather
than being absent — a host whose containers have only just become visible would
otherwise contribute nothing to this screen until the next check, which is not
the same as having nothing on it.

The check ticks hourly and a result lasts twelve hours, so a tick where
everything is current costs one database query and no registry requests at all.

The Updates tab has a **Host** picker and an image filter, deliberately separate.
One box matching both meant typing a host's name found images whose *name*
contained it somewhere else entirely — searching for `docker` turned up a
container on `control01`. The picker lists every host reporting containers and
accepts typing to narrow it; the text box searches images only.

**"Check registries now"** on the Updates tab runs a pass immediately, and
**ignores the twelve-hour freshness window**. That window exists to stop the
scheduled sweep re-asking registries about answers it already has; it has no
business overriding somebody who has just pressed a button, since the reason to
press it is believing the answer has changed.

It re-asks the registries about images **already discovered** — it does not reach
out to your hosts, so it will not make a host that has not been swept yet appear.

The batch cap still applies: that one is about a registry's rate limit, which does
not care why a request was made. A forced pass that could not cover everything
says how many images are still waiting, rather than quietly doing part of the job.

Images are discovered by the monitor sweep as it reaches each host, on a ten-minute
cadence of their own. Containers change whenever somebody deploys, so they are
deliberately not aged like a kernel version, which changes at a reboot. A fleet
that has just upgraded therefore fills in over the following few sweeps rather
than all at once.

## Rolling an update out

Press **Roll out** on an update. You choose:

- **canary hosts** — per image: how many of an image's hosts prove it first
- **soak** — per image: how long its canaries must run before its other hosts follow
- **batch size** — how many hosts move at once, canaries included
- **failure budget** — stop after this many failures. **0 means no limit.**
- **maintenance window** — optional, in server-local time

The defaults: one canary per image, a five-minute soak, and a halt on the first
failure.

**Canary and soak are per image.** A rollout covering several images ("Update
All") proves each image on its own canary host, and a host waits only on the
images it is about to receive. An image that runs on a single host has nothing to
wait for — its one host is its canary. Before this, the first host's images were
proved and then *every* host waited out the soak, including hosts running images
that canary never touched, which then went out unproven anyway.

**The soak ends with a re-check.** When an image's soak runs out, its canaries are
read again: every container on the target tag must still be running, not failing
its healthcheck, and not restarted since the deploy recreated it. A container that
came up and then fell over — a migration that fails on first real traffic, a crash
a few minutes in — passes the deploy-time check and fails this one. The rollout
halts with the reason, the image's other hosts are never given it, and the
`container.rollout.halted` notification fires. The rollout's detail view shows each
image's state: proving on its canary, soaking until a time, or soak passed.

**The re-check also reads the logs.** Running, healthy and never restarted is not
the same as working. A container whose healthcheck is a port probe keeps passing
while the program behind it fails every request it is given, and that is exactly
what a speech-to-text image did on 2026-10-04: a library in the new build had
dropped an argument the application still passed, every transcription died with a
traceback, and every dashboard said healthy for four hours. So the re-check tails
each canary container's logs from the moment it started and halts the rollout on
the first error trace it finds: a Python traceback, a Go panic, an unhandled
exception, a segfault. Not ordinary `ERROR` lines, which a proxy logs for every
404; the pattern is narrow on purpose.

**After the rollout, a watch.** The soak is minutes; the first real request may
be hours away. Every container a rollout updates is watched for **24 hours**
afterwards: its logs are read from a cursor every ten minutes, and the first error
trace is recorded on the rollout's detail view and raised once as the
`container.rollout.regression` notification, naming the host, the image, the
count and the first line of the trace. The container is left running — it may be
serving fine for most of what it does — and the message says what to check and
how to pin it back. A host that cannot be reached keeps its cursor, so the logs
it did not read are read next time rather than skipped.

**A verify command proves the stack works.** Everything above describes the
container; none of it sends the service a request. On a managed stack you can
set a **verify command**: a shell command run on the host, as root, in the
stack's directory, where exit 0 means working. For the speech-to-text stack above
that is a script which sends one utterance over the Wyoming protocol and checks
that a transcript comes back. The soak re-check runs it on each canary and halts
the rollout if it fails, with the command's output in the reason; the 24-hour
watch runs it on every read and raises `container.rollout.regression` once. It
runs under a two-minute timeout, so a service that accepts connections and never
answers reads as a failure rather than stalling the rollout. Only stacks whose
compose file names the image being updated are asked. Changing the command does
not create a new stack revision: the revision history is the compose file's.

The window, batching and failure budget are the same pacing code image rollouts
obey, so the two cannot drift.

The hosts are chosen when the rollout is created, not rediscovered as it runs. A
rollout whose membership changed underneath it could never be complete, and a
host that started running the image after you approved the change was never part
of what you approved.

### What "verified" means

A host counts as done only when it is **running the target image** — not when
the deploy command exits zero.

That distinction is the point of the feature. When a tag has moved,
`docker compose up -d` finds the tag already present locally, starts the old
bytes again, and exits zero. A rollout counting the exit code would march that
no-op across the whole fleet, report every host as updated, and leave every host
on the vulnerable image.

So an update deploy pulls first, and every host is read back afterwards and
compared against the digest the rollout targets. A host on the right tag but the
wrong bytes **fails** — that is exactly the situation the rollout was started to
fix.

### A registry having a bad few minutes

A pull that fails for a reason that reads as weather — a registry rate limit, a
5xx, a TLS handshake that timed out, a connection reset mid-layer — is not a
verdict on the host. The deploy script pulls up to three times, ten and fifteen
seconds apart, which covers the limit that asks to be retried in microseconds.
If all three fail the host is **not** marked failed: it goes back to pending and
is tried again, five minutes later, and after a second such failure fifteen
minutes after that. The host row says so while it waits ("attempt 1 of 3 did not
get through … tried again in about 5 minutes"). Three attempts across about
twenty minutes outlasts the registry episodes that have actually been seen
(ghcr.io answering every request with `toomanyrequests` for several minutes);
a registry still refusing after that ends the host, and the failure budget then
applies as usual.

A failure that is an answer — no such tag, authentication required, a compose
file compose cannot read — is recorded on the first attempt. Repeating it would
only bury the message under copies of itself.

**Resume** resets the attempt count, so a host you have just asked to go again
does not sit out a pause from before you asked.

### Old versions are removed afterwards

A rollout pulls the new image onto every host. Nothing used to remove the old
one, so a host that took every update kept every version it had ever run: one
GPU host held 75 images, 136 GB of them used by nothing, and crossed the
low-disk warning without anybody having put anything on it.

Now, once a host has **verified**, Provenance removes the other tags of each
repository that landed there. It keeps:

- the **new tag**, and the **tag it replaced** — the version a rollback during
  the soak or the 24-hour watch deploys. The next rollout of that repository
  removes it;
- **every tag a compose file names**: the stacks Provenance manages, and the
  files of every compose project with a container on the host, running or
  stopped. A file can name a tag nothing runs — a service behind a profile that
  is switched off — and removing it would turn the next `up` into a pull;
- **every tag a container uses**, running or stopped. Docker refuses to delete
  an image a container uses, but only while it is the image's last tag; with a
  second tag it just untags, and the container's own reference disappears.

A repository that a compose file on the host names through a variable
(`image: app:${BUILD}`) or by digest alone is left alone on that host, because
which tag it needs cannot be known from outside. Images of any other
repository, and images built locally, are never touched. Removal is never
forced, so Docker's own refusal still stands behind all of this.

None of it can fail or hold up a rollout: the host is already verified, and a
tag that cannot be removed is recorded and left. What was removed — and what
was not, and why, and how much space the host gained — is written to the audit
log as `container.images_pruned`.

Set `PROV_ROLLOUT_PRUNE_OLD_IMAGES=false` to keep every version.

### Pausing, resuming, cancelling

- **Pause** stops new hosts starting. Hosts mid-deploy finish.
- **Resume** carries on. Resuming a *halted* rollout forgives the failures that
  stopped it, so it does not immediately re-halt on the same ones.
- **Cancel** stops for good. Hosts already updated stay updated.

A rollout with an unlimited failure budget reaches **completed** even if every
host failed — that is genuinely the state it is in, so the row shows
`completed · 3 failed` rather than a green tick.

## Updating everything at once

The warning above the list has an **Update all** button: one rollout covering
every image with something available, rather than one rollout per image.

That distinction matters. Ten separate rollouts each pace themselves, so a canary
of one would mean ten hosts taking an unproven update at the same moment — which
is not a canary. One rollout paces the whole operation, and it paces by **host**:
a host takes every update that applies to it, then the next host follows. So a
host is either current or it is not, rather than half-updated across the fleet.

An image a given host does not run is not a failure — a rollout over ten images
rarely has all ten everywhere. A host that turns out to be running none of them by
the time its turn comes is marked **skipped**, not verified: it took no updates,
and recording it as verified would claim one that never happened.

## What can and cannot be updated

It depends on the kind of update, and most of the time you need nothing at all.

**A rebuild — the same tag republished** — needs no compose file changed, so
Provenance does not need to hold one. Every compose-managed container records
which project and service it is and where that project lives, so the update is:
go to that directory, pull that service, bring that service back up. Nothing to
adopt.

**A version bump** — `1.24` to `1.27` — is written *into* the compose file, so
something has to edit it. If no stack owns that file yet, Provenance **adopts the
host's own**: it reads the file, records it as a stack, and applies the change as
a normal revision. From then on the edit has an author, a note and a rollback,
which an edit made to a file nobody owns would not.

Adoption refuses rather than guesses in three cases:

- the compose file is called something other than `docker-compose.yml`. The
  deploy writes that name, so adopting would leave the original **and** put a
  second compose file beside it, and compose would then use whichever its own
  rules prefer. Rename it, or add it as a stack yourself.
- the file does not name the image being updated — then the project at that path
  is not the one this container came from, and rewriting it would edit somebody
  else's stack.
- the recorded directory is not there, which usually means the project was
  deployed from somewhere else.

**If your compose files are deployed from somewhere else** — a git repository, an
rsync target — be aware that adopting one gives you two sources of truth for the
same file, and the next deploy from that source will overwrite what Provenance
wrote. Delete the stack afterwards if you want that host left alone; rebuilds
still work without one.

Two cases still report rather than guess:

- a container started with plain `docker run`, whose run arguments were never
  recorded. Recreating it would mean inventing the parts nobody told us, and one
  that comes back missing a volume is worse than one never touched.
- a compose project whose recorded directory holds no readable project — usually
  one deployed from inside a container, where the path is that container's. Acting
  blind could apply to a *different* project that happens to live at the same path.

Where a stack **is** adopted, it wins: that is the definition of record, and the
one with a history and a rollback.

### A rollout touches only the service it is updating

A stack **deploy** — the button on the Stacks tab — brings up the whole compose
project, because that is what deploying a file means.

A **rollout** is about one image, so it pulls and recreates only the service that
runs it. On a host where one compose project holds a model server, a vector
database and six other things, updating `curl` restarts `curl`. It also does not
pass `--remove-orphans`: removing containers the file no longer defines is a
whole-project decision, and making it as a side effect of updating one image
would delete things nobody mentioned.

A narrowed deploy still brings along anything sharing that service's **network
namespace** — `network_mode: "service:vpn"` and the like. Those containers have no
network stack of their own; recreating the one they live inside destroys it, and
they are left attached to a container that no longer exists. They keep running and
keep reporting healthy, with no network at all, which is the worst way for it to
fail. This is the one case where touching only what was asked for is wrong: the
blast radius is already wider than the service, whether or not the deploy acts on
it.

`depends_on` is not followed. That is start order, and a container whose
dependency restarts is not broken by it.

If the compose service cannot be established, the whole project is brought up
instead — a deploy that touches more than it needed is recoverable, and one that
touches nothing because a name was guessed wrong is an update reported as applied
that never happened.

### How the compose file is edited

Line by line, not parsed and re-emitted. A YAML round-trip drops your comments,
renormalises your quoting and reorders your keys — which buries a one-line tag
bump in a diff nobody can review, attached to a change you are being asked to
approve. Provenance changes the bytes it was asked to change and nothing else.

Only exact repository *and* tag matches move. Rewriting `nginx:1.24` leaves
alone:

- `nginx-extras:1.24` — a different repository
- `ghcr.io/nginx:1.24` — a different registry
- `nginx:1.24-alpine` — a different variant
- `registry.example.com:5000/app:1.4` — where the `:5000` is a port, not a tag

A digest pin is dropped rather than carried onto the new tag, where it would
name the old bytes.

Every rewrite is a normal stack revision, visible in the stack's history and
rollback-able like any other.

## A deploy that does not come up

A deploy writes the stored compose file over the host's, keeping the previous one
beside it as `docker-compose.yml.prev`, and brings the project up. Two things can
go wrong, and they are handled differently:

**The file does not parse.** compose's own parser is the check, run before
anything is acted on, and the previous file goes straight back. Nothing was
touched, so nothing was disturbed.

**The file parses and the stack does not come up.** This is the expensive one, and
it used to leave the host on the new file with the service stopped — until somebody
noticed and rolled back by hand. Now the last file that *worked* is restored, brought
up again, and the on-host revision marker is put back to the revision the host was
actually running. The rejected file is kept as `docker-compose.yml.rejected` so it
can be read.

Three files live beside the compose file on the host, and the difference between them
is the difference between a working restore and a useless one:

| file | what it is |
|---|---|
| `docker-compose.yml.last-good` | the last one this host actually brought up. Written only on success, never touched by a failure. This is what a restore and a rollback prefer. |
| `docker-compose.yml.prev` | the one that was there before this deploy, whatever state it was in. The fallback for a host with no known-good copy yet. |
| `docker-compose.yml.rejected` | the one that just failed, kept so it can be read. |

`.prev` is rotated at the start of every deploy — but **not when nothing is running on
the file that is there**, because that file is not one that works and `.prev` already
holds something better. Without that rule a second failed deploy copies the broken live
file over the good `.prev`, the restore puts back the file it just rejected, and the host
is left with no working compose file anywhere. That happened.

### The same revision is not deployed twice

If the last deploy of *this* revision failed and the definition has not changed since,
Deploy asks first. Pressing it again sends the identical file and gets the identical
result; the row saying "failed at r3" is describing an attempt, not inviting a retry of
it. The dialog names the revision, the host, when it failed and what it said, and offers
**Deploy it again anyway** — because a retry is reasonable when the thing that was fixed
is not in the compose file. Editing the definition makes a new revision, which is not
this case and is not asked about.

The deploy is still recorded as **failed**, because it was: the definition in
Provenance is the thing that needs fixing, and the stack row goes on saying so.
What changed is that the service is running while you fix it. The error names which
of the two happened:

> deploy failed on `identity` (exit 1) — the previous compose file was restored and
> the stack is running on it. The rejected file is on the host as
> `docker-compose.yml.rejected`

and, when even that did not work, says plainly that the stack is down.

### A database major version is refused

A compose file that moves `postgres`, `mysql`, `mongo`, `elasticsearch` and the
like **forward across a major version** is refused before the host is touched:

> service "postgres" would move postgres from 17.11-alpine to 18.6-alpine, which
> crosses a major version of an image that owns its on-disk format: the new one
> will refuse the existing data directory and the stack will not come up. That
> needs pg_upgrade first.

The comparison is against the image the host is **running**, not against the
previous revision, because what matters is the format on disk and the only
evidence of that is the image which has been writing it. A patch or minor move is
untouched. A deploy narrowed to one service only considers that service and
whatever shares its network namespace, since nothing else is brought up.

This is the same rule the Updates list and rollouts apply, in one place rather than
three. The difference here is that a deploy is a person's own file, so the dialog
offers a way through — **the data is migrated — deploy anyway** — which is recorded
in the audit trail as an acknowledged waiver. Automation never gets that option: a
rollout has no migration plan.

It earns this because it happened. A Keycloak went down twice for the same pinned
`postgres:18.6-alpine` over a version 17 data directory: the first time from a
rollout, and the second time from a Deploy that re-applied the stored file, because
the fix from the first had been made on the host where nothing reads it.

## When a host shows nothing

The **Containers** section of a host's detail page says which of these it is,
because they need different actions:

- **no container runtime is installed** — nothing to collect.
- **a container daemon is running but no docker or podman command is installed
  for this account** — the daemon is there; the client is not.
- **cannot use /var/run/docker.sock and has no passwordless sudo here** — the
  socket is root-owned. Provenance tries unprivileged first, then non-interactive
  `sudo`; when neither works it says so, names the socket's group, and gives both
  ways out: add the account to that group, or give it `NOPASSWD` sudo.

Sudo is attempted with `-n`, so a host that would prompt fails immediately rather
than hanging a sweep on a password nobody is there to type. The commands are
read-only either way — `ps` and `image inspect`.

"Nothing is running" and "we could not look" are recorded separately and never
rendered the same. An empty list on a host carrying the most software is exactly
the wrong thing to report as clean.

## Provenance's own containers

The containers that make up Provenance are **shown but never offered for update**.
They carry a **upgraded by bundle** badge, and "Update all" skips them.

This is not only its own images — those are built locally and are excluded
anyway, having no registry digest. It is the third-party containers the
application is *made of*: the PostgreSQL holding its data, the Redis holding its
sessions, the guacd carrying its remote-desktop connections. Those are ordinary
registry images and would otherwise be offered like any other.

They are excluded because upgrading this application is not the same operation as
pulling a newer image. A bundle verifies a signature, takes a pre-upgrade database
backup, applies migrations in order, keeps a `:rollback` anchor, and restarts the
stack in a sequence that survives the backend replacing itself. A container
rollout does none of that — and could not even report what it did, because the
backend running the rollout is what gets restarted.

Upgrade them from **Settings → Updates** instead.

They stay visible on purpose. What the instance is running, and what is wrong
with those images, is exactly what an operator should be able to see — the
vulnerability scanning of postgres or guacd is some of the most useful this does.
Only *updating* them this way is refused.

Recognised by compose project, defaulting to `provenance`. A deployment that
renamed its compose project should set `containers.selfProject` to match, or its
own database would be offered for update.

## Vulnerability scanning

Container images are scanned with the same grype sidecar the host scans use, on
a daily pass.

Scanning is keyed by **digest** and deduplicated across the fleet: the same
image running on twenty hosts is fetched and scanned once, because the answer is
identical and scanning it per host would multiply bandwidth, disk and registry
rate-limit pressure for nothing.

A digest's contents never change, so a result is re-scanned when the
*vulnerability database* moves — which is what turns a clean image into a
vulnerable one without anybody touching the image.

An image that could not be scanned records *why*. An image that could not be
pulled must never read as an image with no vulnerabilities.

## Permissions

| action | permission |
|---|---|
| see stacks, updates and rollouts | `Host.View` |
| add or edit a stack definition | `Host.Edit` |
| deploy, roll back, start or control a rollout | `Command.Run` |
| see and trigger update checks and image scans | `Host.Scan` |

Deploying needs `Command.Run` because writing a file to a host and bringing
containers up *is* running something on that host — it would be strange for the
permission governing one command not to govern the one that runs several.
