package sbctlstats

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	M "github.com/sagernet/sing/common/metadata"
)

func TestObservedTargets(t *testing.T) {
	original := M.ParseSocksaddr("Media.Example.:443")
	routed := M.ParseSocksaddr("[2001:db8::1]:8443")
	meta := adapter.InboundContext{RequestedDestination: original, Destination: routed, DestinationAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	c := buildConnection(&trafficcontrol.TrackerMetadata{Metadata: meta}, 0, 0, false)
	if c.Domain != "media.example" || c.DomainSource != "requested" || c.RequestedDestination != original.String() || c.DestinationIP != "2001:db8::1" || c.DestinationPort != 8443 {
		t.Fatal(c)
	}
	meta.RequestedDestination = M.ParseSocksaddr("198.18.0.3:444")
	meta.Destination = original
	meta.DNSMappedDomain = "media.example"
	meta.FakeIP = true
	target := targetsOf(&meta)
	if target.domain != "" || target.ip.IsValid() {
		t.Fatal("DNS association counted as observed", target)
	}
	meta.RequestedDestination = original
	meta.FakeIP = false
	meta.DNSMappedDomain = ""
	if target := targetsOf(&meta); target.ip.IsValid() || target.domain != "media.example" {
		t.Fatal("DNS candidate used as observed IP", target)
	}
	if v := bytesPerSecond(20<<30, time.Second); v != 20<<30 {
		t.Fatal("large measured rate overflow", v)
	}
}

func TestTargetRateUsesAllActiveConnections(t *testing.T) {
	mgr := trafficcontrol.NewManager()
	svc := New(mgr, Options{})
	out := testOutbound{}
	track := func(name string, n int) func(int) {
		tr := mgr.RoutedFlow(context.Background(), adapter.InboundContext{Domain: name, Destination: M.ParseSocksaddr("192.0.2.1:80"), OutboundChain: []adapter.Outbound{out}}, nil, out)
		tr.AttachFlow(nil)
		tr.CountForward(n)
		return tr.CountForward
	}
	for i := range 120 {
		track(fmt.Sprintf("long-%d.test", i), 10000+i)
	}
	var add []func(int)
	for range 12 {
		add = append(add, track("hot.test", 1))
	}
	snap := func(base, at time.Time) *Response {
		r := new(Response)
		all := newTotals()
		svc.targetSampler.collect(&all, mgr, func() {}, base, at, r)
		return r
	}
	at := time.Now()
	first := snap(time.Time{}, at)
	if first.Targets.RateWindowMs != 0 {
		t.Fatal(first.Targets)
	}
	for _, update := range add {
		update(50)
	}
	r := snap(at, at.Add(time.Second))
	v := r.Targets
	if len(r.ActiveConnections) != 100 || len(v.Domains) != 100 || v.DomainCount != 121 || v.DomainConnections != 132 || v.IPCount != 1 || v.IPConnections != 132 || v.RateWindowMs != 1000 {
		t.Fatalf("coverage=%+v", v)
	}
	if got := v.Domains[0]; got.Name != "hot.test" || got.UploadBps != 600 || got.UploadBytes != 612 || got.ActiveConnections != 12 {
		t.Fatal(got)
	}
	for _, detail := range r.ActiveConnections {
		if detail.Domain == "hot.test" {
			t.Fatal("fixture expected hot rank outside top details")
		}
	}
	later := at.Add(time.Minute)
	if got := snap(at.Add(time.Second), later).Targets; got.RateWindowMs != 0 || got.Domains[0].UploadBps != 0 {
		t.Fatal("stale baseline counted as current rate")
	}
}
