package host_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	corehost "github.com/easytier/easytier/easytier-go"
	"github.com/easytier/easytier/easytier-go/platform"
)

const (
	quicServerIP    = "10.144.0.101"
	quicDestination = quicServerIP + ":8080"
)

type quicProxySockets struct {
	recordingSocketFactory
	destination *net.TCPAddr
}

func (s *quicProxySockets) ConnectTCP(
	ctx context.Context,
	options platform.TCPConnectOptions,
) (net.Conn, error) {
	if options.RemoteAddr.String() == quicDestination {
		if options.Purpose != platform.TCPConnectProxyNAT {
			return nil, fmt.Errorf("unexpected TCP connect purpose %v", options.Purpose)
		}
		options.RemoteAddr = s.destination
	}
	return s.recordingSocketFactory.ConnectTCP(ctx, options)
}

func TestQUICProxyTCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// No overlay TCP listener, subnet route or no_tun forwarding is set up.
	// Only a wrapped proxy stream can reach this host-side destination.
	backend, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	sockets := &quicProxySockets{destination: backend.Addr().(*net.TCPAddr)}
	host, err := corehost.New(ctx, corehost.Options{
		Platform: platform.Services{Sockets: sockets},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close(ctx)
	server, err := host.CreateInstance(ctx, instanceConfig(t, 101, quicServerIP, 0, false, true))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(ctx)
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	client, err := host.CreateInstanceTOML(ctx, "quic-client", "", fmt.Sprintf(`
ipv4 = "10.144.0.102/24"
[network_identity]
network_name = "default"
network_secret = "test"
[[peer]]
uri = "tcp://127.0.0.1:%d"
[flags]
disable_p2p = true
enable_encryption = false
enable_quic_proxy = true
`, sockets.listenerPort(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(ctx)
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitForOverlayRoute(t, ctx, client, netip.MustParseAddr(quicServerIP))
	dialCtx, stopDial := context.WithTimeout(ctx, 10*time.Second)
	defer stopDial()
	connection, err := client.Dial(dialCtx, "tcp4", quicDestination)
	if err != nil {
		t.Fatalf("dial over QUIC proxy: %v", err)
	}
	defer connection.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := backend.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	peer, err := backend.Accept()
	if err != nil {
		t.Fatalf("accept proxied TCP: %v", err)
	}
	defer peer.Close()
	if err := connection.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	assertStreamExchange(t, connection, peer, bytes.Repeat([]byte("request"), 1024))
	assertStreamExchange(t, peer, connection, bytes.Repeat([]byte("response"), 1024))
}
