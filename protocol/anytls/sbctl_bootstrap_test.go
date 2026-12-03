package anytls

import (
	"context"
	"crypto/sha256"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

// A freshly enrolled VPS may publish a TLS listener before its first user is
// granted. Exercise the actual inbound's password gate after TLS decryption.
func TestBootstrapEmptyUsersDenyAccess(t *testing.T) {
	ctx := context.Background()
	instance, err := NewInbound(ctx, nil, log.NewNOPFactory().Logger(), "anytls-in", option.AnyTLSInboundOptions{Users: []option.AnyTLSUser{}})
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go instance.(*Inbound).NewConnection(ctx, server, adapter.InboundContext{}, func(reason error) { ended <- reason })
	login := sha256.Sum256(nil)
	if _, err := client.Write(login[:]); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if err == nil || !strings.Contains(err.Error(), "unknown user password") {
			t.Fatalf("unexpected result: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("unauthorized client was not refused")
	}
}
