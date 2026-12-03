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

// Benchmark the same full live snapshot on an 8192-flow, 512-target fixture.
func BenchmarkFleetLiveSnapshot(b *testing.B) {
	mgr := trafficcontrol.NewManager()
	svc := New(mgr, Options{NodeID: "test"})
	out := testOutbound{}
	for i := range 8192 {
		addr := netip.AddrFrom4([4]byte{192, 0, byte(i / 256 % 2), byte(i)})
		meta := adapter.InboundContext{Inbound: "entry", Domain: fmt.Sprintf("site-%d.test", i%512), Destination: M.Socksaddr{Addr: addr, Port: 443}, OutboundChain: []adapter.Outbound{out}}
		tr := mgr.RoutedFlow(context.Background(), meta, nil, out)
		tr.AttachFlow(nil)
		tr.CountForward((i * 71) % 50000)
		tr.CountReverse((i * 13) % 50000)
	}
	svc.Query(Request{Action: "counters"})
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		svc.rateAt = time.Now().Add(-time.Second)
		if len(svc.Query(Request{Action: "counters"}).ActiveConnections) != 100 {
			b.Fatal("incomplete active sample")
		}
	}
}
