package portprobe

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

func host(ref string) plugin.Target {
	return plugin.Target{ID: "host:a", Kind: plugin.TargetHost, Ref: ref}
}

// listen opens real listeners so the observer exercises its actual dial path.
func listen(t *testing.T, n int) []string {
	t.Helper()
	var addrs []string
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		addrs = append(addrs, ln.Addr().String())
	}
	return addrs
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// observeOnly restricts the scan to the given ports, so a test does not open
// sixty-odd connections to the machine running it.
func observeOnly(t *testing.T, tgt plugin.Target, ports string) []string {
	t.Helper()
	o := New()
	o.Timeout = 500 * time.Millisecond

	if tgt.Labels == nil {
		tgt.Labels = map[string]string{}
	}
	tgt.Labels[LabelPorts] = ports

	// Replace the default list for the duration of the call.
	saved := defaultPorts
	defaultPorts = nil
	defer func() { defaultPorts = saved }()

	obs, err := o.Observe(context.Background(), tgt)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if len(obs) != 1 || obs[0].Kind != Kind {
		t.Fatalf("observations = %+v", obs)
	}
	return obs[0].Items
}

func TestOpenPortsAreObservedAndClosedOnesAreNot(t *testing.T) {
	addrs := listen(t, 2)
	open1, open2 := portOf(t, addrs[0]), portOf(t, addrs[1])

	// A port nothing is listening on. Port 1 is reserved and will refuse.
	got := observeOnly(t, host("127.0.0.1"), open1+","+open2+",1")

	want := map[string]bool{open1 + "/tcp": true, open2 + "/tcp": true}
	for _, item := range got {
		if !want[item] {
			t.Errorf("unexpected port reported: %s", item)
		}
		delete(want, item)
	}
	if len(want) != 0 {
		t.Errorf("listening ports not reported: %v (got %v)", want, got)
	}
}

func TestObservationIsSorted(t *testing.T) {
	addrs := listen(t, 3)
	ports := portOf(t, addrs[0]) + "," + portOf(t, addrs[1]) + "," + portOf(t, addrs[2])

	got := observeOnly(t, host("127.0.0.1"), ports)
	for i := 1; i < len(got); i++ {
		if got[i-1] > got[i] {
			t.Fatalf("observation is not sorted, so two identical scans would differ: %v", got)
		}
	}
}

// An incomplete picture recorded as complete would make the next comparison
// report everything unreached as closed.
func TestCancelledObservationIsAnError(t *testing.T) {
	o := New()
	o.Timeout = time.Second

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	tgt := host("127.0.0.1")
	tgt.Labels = map[string]string{LabelPorts: "22"}
	if _, err := o.Observe(ctx, tgt); err == nil {
		t.Fatal("a cancelled observation was reported as complete")
	}
}

// A port opening is the signal. The direction matters: something appearing is
// worse than something going away.
func TestChangedSeverities(t *testing.T) {
	o := New()
	tgt := host("web01.internal")

	opened := o.Changed(tgt, plugin.Change{Kind: Kind, Added: []string{"6379/tcp"}})
	if len(opened) != 1 {
		t.Fatalf("got %d findings for an opened port", len(opened))
	}
	if opened[0].Severity != finding.SeverityHigh {
		t.Fatalf("an opened port is %q, want high", opened[0].Severity)
	}
	if !strings.Contains(opened[0].Evidence.Content, "6379/tcp") {
		t.Fatalf("evidence does not name the port: %q", opened[0].Evidence.Content)
	}

	closed := o.Changed(tgt, plugin.Change{Kind: Kind, Removed: []string{"443/tcp"}})
	if len(closed) != 1 {
		t.Fatalf("got %d findings for a closed port", len(closed))
	}
	// Lower, but not silent: either an outage or a machine that is no longer
	// the one it was.
	if closed[0].Severity != finding.SeverityMedium {
		t.Fatalf("a closed port is %q, want medium", closed[0].Severity)
	}

	both := o.Changed(tgt, plugin.Change{Kind: Kind, Added: []string{"6379/tcp"}, Removed: []string{"443/tcp"}})
	if len(both) != 2 {
		t.Fatalf("got %d findings, want one per direction", len(both))
	}
}

func TestInternetFacingIsCalledOut(t *testing.T) {
	o := New()
	tgt := host("web01.internal")
	tgt.Internet = true

	got := o.Changed(tgt, plugin.Change{Kind: Kind, Added: []string{"6379/tcp"}})
	if !strings.Contains(got[0].Evidence.Content, "internet-facing") {
		t.Fatalf("evidence does not mention exposure: %q", got[0].Evidence.Content)
	}
}

func TestFindingsAreValid(t *testing.T) {
	o := New()
	for _, r := range o.Changed(host("web01"), plugin.Change{
		Kind: Kind, Added: []string{"6379/tcp"}, Removed: []string{"443/tcp"},
	}) {
		if err := r.Validate(); err != nil {
			t.Errorf("invalid finding: %v", err)
		}
	}
}

// Sixty-five thousand connections per host, per run, to answer a question a
// hundred ports already answer.
func TestDefaultPortListIsCurated(t *testing.T) {
	if len(defaultPorts) == 0 {
		t.Fatal("no default ports")
	}
	if len(defaultPorts) > 200 {
		t.Fatalf("%d default ports is not a curated list", len(defaultPorts))
	}
	for _, p := range defaultPorts {
		if p < 1 || p > 65535 {
			t.Errorf("%d is not a port", p)
		}
	}
	// The ones most worth noticing.
	want := map[int]bool{22: true, 6379: true, 5432: true, 3306: true, 9200: true, 27017: true}
	for _, p := range defaultPorts {
		delete(want, p)
	}
	if len(want) != 0 {
		t.Errorf("the default list omits %v", want)
	}
}

func TestExtraPortsFromTheTarget(t *testing.T) {
	tgt := host("web01")
	tgt.Labels = map[string]string{LabelPorts: "7777, 8888"}

	ports, err := portsFor(tgt)
	if err != nil {
		t.Fatal(err)
	}
	found := map[int]bool{}
	for _, p := range ports {
		found[p] = true
	}
	if !found[7777] || !found[8888] {
		t.Fatal("configured ports were not added")
	}
	if !found[22] {
		t.Fatal("the default list was replaced rather than extended")
	}

	bad := host("web01")
	bad.Labels = map[string]string{LabelPorts: "not-a-port"}
	if _, err := portsFor(bad); err == nil {
		t.Fatal("a malformed port list was accepted")
	}
}

func TestHostParsing(t *testing.T) {
	good := map[string]string{
		"web01.internal":           "web01.internal",
		"web01.internal:22":        "web01.internal",
		"https://example.com/path": "example.com",
		"127.0.0.1":                "127.0.0.1",
	}
	for in, want := range good {
		got, err := hostOf(in)
		if err != nil {
			t.Errorf("hostOf(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"", "has space", "a/b"} {
		if _, err := hostOf(in); err == nil {
			t.Errorf("hostOf(%q) was accepted", in)
		}
	}
}

// Probing ports is active, and a registry at the default passive ceiling must
// not run it.
func TestTierIsActive(t *testing.T) {
	if New().Meta().Tier != plugin.TierActive {
		t.Fatal("opening connections to unadvertised ports should be active")
	}
	var _ plugin.Observer = New()
}

func TestSupports(t *testing.T) {
	o := New()
	if !o.Supports(host("web01")) {
		t.Error("a host target was rejected")
	}
	if !o.Supports(plugin.Target{Kind: plugin.TargetSite, Ref: "example.com"}) {
		t.Error("a site target was rejected")
	}
	if o.Supports(plugin.Target{Kind: plugin.TargetRepo, Ref: "."}) {
		t.Error("a repo target was accepted")
	}
}
