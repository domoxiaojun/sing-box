package sbctlagent

import (
	"io"
	"net"
	"runtime"
	"strconv"
	"testing"
	"testing/fstest"
	"time"
)

func TestHostInterfaceSysfs(t *testing.T) {
	const name = "enp1s0"
	const prefix = "sys/class/net/" + name + "/"
	files := fstest.MapFS{"proc/sys/kernel/random/boot_id": {Data: []byte("f75aa987-1234-4cde-99a0-79b01d218281\n")}, prefix + "ifindex": {Data: []byte("7\n")}, prefix + "statistics/rx_bytes": {Data: []byte("18446744073709551615\n")}, prefix + "statistics/tx_bytes": {Data: []byte("0\n")}}
	got := readHostInterface(files, name)
	if got == nil || got.Index != 7 || got.TX != "0" || got.RX != "18446744073709551615" || got.At.IsZero() {
		t.Fatalf("bad sample: %+v", got)
	}
	for _, bad := range []string{"", "../eth0", ".", "ethX"} {
		if readHostInterface(files, bad) != nil {
			t.Fatal("unavailable interface produced a sample")
		}
	}
	delete(files, prefix+"statistics/tx_bytes")
	if readHostInterface(files, name) != nil {
		t.Fatal("missing TX reported as zero")
	}
}

func TestLinuxHostInterfaceLoopbackTraffic(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux sysfs")
	}
	before := observedHostInterface("lo")
	if before == nil {
		t.Fatal("loopback kernel counters unavailable")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			defer c.Close()
			_, e = io.Copy(io.Discard, c)
		}
		done <- e
	}()
	conn, e := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	_, e = conn.Write(make([]byte, 8192))
	conn.Close()
	if e != nil {
		t.Fatal(e)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	after := observedHostInterface("lo")
	if after == nil || after.BootID != before.BootID || after.Index != before.Index {
		t.Fatal("loopback identity changed")
	}
	delta := func(a, b string) uint64 {
		x, _ := strconv.ParseUint(a, 10, 64)
		y, _ := strconv.ParseUint(b, 10, 64)
		return x - y
	}
	if delta(after.RX, before.RX) < 8192 || delta(after.TX, before.TX) < 8192 {
		t.Fatal("transfer missing from loopback RX/TX")
	}
}
