package monitor

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/kforbus3/provenance/backend/internal/models"
)

// The overlay head start: a host whose overlay works is logged into once per probe,
// not once per address.
//
// Before it, every address was dialled at once. On a host with a working overlay
// both the overlay and the LAN login succeeded, and the LAN one was dropped straight
// after authenticating -- half of the monitor's logins in every host's auth log were
// that discarded second one, and about 0.3% of them landed while sshd was still
// sending its post-login notices, which sshd logs as
// "fatal: ssh_packet_send_debug: send DEBUG: Broken pipe" (13-18 a day per host).

// dialLog records when each address was dialled, relative to the race starting.
type dialLog struct {
	mu    sync.Mutex
	t0    time.Time
	at    map[string]time.Duration
	order []string
}

func newDialLog() *dialLog { return &dialLog{t0: time.Now(), at: map[string]time.Duration{}} }

func (l *dialLog) mark(addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at[addr] = time.Since(l.t0)
	l.order = append(l.order, addr)
}

func (l *dialLog) dialled() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.order...)
}

func (l *dialLog) when(addr string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	d, ok := l.at[addr]
	return d, ok
}

// fakeDial answers each address after its delay with its error (nil = success).
func fakeDial(l *dialLog, delay map[string]time.Duration, fail map[string]error) func(context.Context, string) probeResult {
	return func(ctx context.Context, addr string) probeResult {
		l.mark(addr)
		select {
		case <-time.After(delay[addr]):
		case <-ctx.Done():
			return probeResult{addr: addr, err: ctx.Err()}
		}
		return probeResult{addr: addr, err: fail[addr]}
	}
}

var (
	hsOverlay  = "10.100.0.12"
	hsLAN      = "10.0.2.158"
	hsHostname = "ids"
	threeAddr  = []string{hsOverlay, hsLAN, hsHostname}
	errRefused = errors.New("connection refused")
)

func TestAWorkingOverlayIsDialledAlone(t *testing.T) {
	l := newDialLog()
	all := raceCandidates(context.Background(), threeAddr, hsOverlay, time.Second,
		fakeDial(l, map[string]time.Duration{hsOverlay: 20 * time.Millisecond}, nil))

	if got := l.dialled(); len(got) != 1 || got[0] != hsOverlay {
		t.Fatalf("dialled %v; want only the overlay address", got)
	}
	if len(all) != 1 || all[0].addr != hsOverlay || all[0].err != nil {
		t.Fatalf("results %+v; want the overlay's success alone", all)
	}
}

func TestAFailingOverlayDialsTheRestAtOnce(t *testing.T) {
	l := newDialLog()
	headStart := 2 * time.Second
	start := time.Now()
	all := raceCandidates(context.Background(), threeAddr, hsOverlay, headStart,
		fakeDial(l, nil, map[string]error{hsOverlay: errRefused}))

	for _, a := range []string{hsLAN, hsHostname} {
		at, ok := l.when(a)
		if !ok {
			t.Fatalf("%s was never dialled after the overlay failed", a)
		}
		if at > headStart/4 {
			t.Fatalf("%s dialled after %v; a failed overlay must not wait out the %v head start", a, at, headStart)
		}
	}
	if len(all) != 3 {
		t.Fatalf("got %d results; want all three", len(all))
	}
	if el := time.Since(start); el > headStart/2 {
		t.Fatalf("race took %v; want well under the head start", el)
	}
}

func TestASlowOverlayStartsTheRestAfterTheHeadStart(t *testing.T) {
	l := newDialLog()
	headStart := 150 * time.Millisecond
	all := raceCandidates(context.Background(), threeAddr, hsOverlay, headStart,
		fakeDial(l, map[string]time.Duration{hsOverlay: 400 * time.Millisecond}, nil))

	at, ok := l.when(hsLAN)
	if !ok {
		t.Fatal("the LAN address was never dialled while the overlay was slow")
	}
	if at < headStart-20*time.Millisecond {
		t.Fatalf("LAN dialled after %v; want no earlier than the %v head start", at, headStart)
	}
	if len(all) != 3 {
		t.Fatalf("got %d results; want every started dial to settle", len(all))
	}
	// The overlay still wins when it answers, via settleProbe.
	if chosen, _ := settleProbe(all, hsOverlay); chosen == nil || chosen.addr != hsOverlay {
		t.Fatalf("chose %+v; want the overlay", chosen)
	}
}

func TestNoHeadStartWithoutAnOverlay(t *testing.T) {
	for _, tc := range []struct {
		name       string
		candidates []string
		wg         string
		headStart  time.Duration
	}{
		{"no overlay address", []string{hsLAN, hsHostname}, "", time.Second},
		{"head start turned off", threeAddr, hsOverlay, 0},
		{"overlay is the only address", []string{hsOverlay}, hsOverlay, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newDialLog()
			delay := map[string]time.Duration{}
			for _, a := range tc.candidates {
				delay[a] = 50 * time.Millisecond
			}
			all := raceCandidates(context.Background(), tc.candidates, tc.wg, tc.headStart, fakeDial(l, delay, nil))
			if len(all) != len(tc.candidates) {
				t.Fatalf("got %d results; want one per address", len(all))
			}
			for _, a := range tc.candidates {
				if at, ok := l.when(a); !ok || at > 30*time.Millisecond {
					t.Fatalf("%s dialled at %v (ok=%v); want every address at once", a, at, ok)
				}
			}
		})
	}
}

func TestACancelledProbeDialsNothingMore(t *testing.T) {
	l := newDialLog()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	all := raceCandidates(ctx, threeAddr, hsOverlay, time.Second,
		fakeDial(l, map[string]time.Duration{hsOverlay: 5 * time.Second}, nil))

	if got := l.dialled(); len(got) != 1 {
		t.Fatalf("dialled %v after cancellation; want only the overlay", got)
	}
	if len(all) != 1 || all[0].err == nil {
		t.Fatalf("results %+v; want the overlay's cancellation", all)
	}
}

func TestHeadStartSetting(t *testing.T) {
	for _, tc := range []struct {
		set, want time.Duration
	}{{0, defaultOverlayHeadStart}, {250 * time.Millisecond, 250 * time.Millisecond}, {-1, 0}} {
		if got := (&Monitor{overlayHeadStart: tc.set}).headStart(); got != tc.want {
			t.Errorf("overlayHeadStart=%v: headStart()=%v, want %v", tc.set, got, tc.want)
		}
	}
}

// End to end, through a real jump host and a real managed host: the managed host
// counts every login. Overlay and hostname both reach it, as they do on the
// production fleet, so before the head start both logins completed.
func TestAWorkingOverlayIsTheOnlyLoginOnTheHost(t *testing.T) {
	managed := startStub(t, false)
	jump := startStub(t, true)
	m := jumpTestMonitor(t, jump.addr)
	h := models.Host{Hostname: "localhost", WGAddress: "127.0.0.1", SSHPort: splitPort(t, managed.addr),
		SSHUser: "prov", Inventory: fresh()}

	st, _, _ := m.probe(context.Background(), hostSigner(t), nil, &h)
	if st.Status != "online" || !st.WGOK {
		t.Fatalf("expected online over the overlay, got status=%q wgOk=%v (%s)", st.Status, st.WGOK, st.LastError)
	}
	if n := managed.accepted.Load(); n != 1 {
		t.Fatalf("the host saw %d logins from one probe; want 1 (the overlay's)", n)
	}
}

// A refused overlay falls back to the LAN address straight away, without waiting
// out the head start, and is reported as an overlay problem (wgOk=false).
func TestARefusedOverlayFallsBackToTheLANAtOnce(t *testing.T) {
	managed := startStub(t, false) // listens on 127.0.0.1 only, so [::1] is refused
	jump := startStub(t, true)
	m := jumpTestMonitor(t, jump.addr)
	m.overlayHeadStart = 5 * time.Second
	h := models.Host{Hostname: "127.0.0.1", Address: "127.0.0.1", WGAddress: "::1",
		SSHPort: splitPort(t, managed.addr), SSHUser: "prov", Inventory: fresh()}

	start := time.Now()
	st, _, _ := m.probe(context.Background(), hostSigner(t), nil, &h)
	if st.Status != "online" || st.WGOK {
		t.Fatalf("expected online over the LAN with wgOk=false, got status=%q wgOk=%v (%s)", st.Status, st.WGOK, st.LastError)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("probe took %v; a refused overlay must not wait out the 5s head start", el)
	}
}
