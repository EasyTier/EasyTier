package hostabi

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/easytier/easytier/easytier-go/internal/reactor"
	"github.com/metacubex/wazero/experimental/wazerotest"
)

type readWithErrorConn struct {
	net.Conn
	err error
}

func (connection readWithErrorConn) Read(buffer []byte) (int, error) {
	return copy(buffer, "x"), connection.err
}

func TestTakeReadWithDataAndError(t *testing.T) {
	for _, test := range []struct {
		err        error
		wantStatus int32
		wantByte   byte
	}{
		{io.EOF, 1, 'x'},
		{io.ErrUnexpectedEOF, statusIOError, 0},
	} {
		t.Run(test.err.Error(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			host, peer := net.Pipe()
			defer peer.Close()
			runtime := reactor.New(ctx, reactor.Options{
				InitialStreams: map[uint64]net.Conn{1: readWithErrorConn{host, test.err}},
			})
			defer runtime.Close()
			adapter, err := New(runtime)
			if err != nil {
				t.Fatal(err)
			}
			module := wazerotest.NewModule(wazerotest.NewMemory(wazerotest.PageSize))
			if status := adapter.startRead(ctx, module, 1, 1, 1); status != 0 {
				t.Fatalf("start read status = %d", status)
			}
			waitCompletion(t, ctx, runtime)
			if status := adapter.takeRead(ctx, module, 1, 0, 1); status != test.wantStatus {
				t.Fatalf("take read status = %d, want %d", status, test.wantStatus)
			}
			if got, ok := module.Memory().ReadByte(0); !ok || got != test.wantByte {
				t.Fatalf("destination = %q, want %q", got, test.wantByte)
			}
		})
	}
}
