package reactor

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type controlledReadResult struct {
	data []byte
	err  error
}

type controlledReadRequest struct {
	result chan controlledReadResult
}

type controlledReadConn struct {
	reads     chan controlledReadRequest
	closed    chan struct{}
	closeOnce sync.Once
}

func newControlledReadConn() *controlledReadConn {
	return &controlledReadConn{
		reads:  make(chan controlledReadRequest, 2),
		closed: make(chan struct{}),
	}
}

func (connection *controlledReadConn) Read(buffer []byte) (int, error) {
	request := controlledReadRequest{result: make(chan controlledReadResult, 1)}
	select {
	case connection.reads <- request:
	case <-connection.closed:
		return 0, net.ErrClosed
	}
	select {
	case result := <-request.result:
		return copy(buffer, result.data), result.err
	case <-connection.closed:
		return 0, net.ErrClosed
	}
}

func (connection *controlledReadConn) Write(payload []byte) (int, error) {
	select {
	case <-connection.closed:
		return 0, net.ErrClosed
	default:
		return len(payload), nil
	}
}

func (connection *controlledReadConn) Close() error {
	connection.closeOnce.Do(func() { close(connection.closed) })
	return nil
}

func (*controlledReadConn) LocalAddr() net.Addr  { return streamTestAddr("local") }
func (*controlledReadConn) RemoteAddr() net.Addr { return streamTestAddr("remote") }

func (*controlledReadConn) SetDeadline(time.Time) error      { return nil }
func (*controlledReadConn) SetReadDeadline(time.Time) error  { return nil }
func (*controlledReadConn) SetWriteDeadline(time.Time) error { return nil }

type streamTestAddr string

func (streamTestAddr) Network() string        { return "test" }
func (address streamTestAddr) String() string { return string(address) }

func waitForReadRequest(t *testing.T, connection *controlledReadConn) controlledReadRequest {
	t.Helper()
	select {
	case request := <-connection.reads:
		return request
	case <-time.After(time.Second):
		t.Fatal("stream read did not start")
		return controlledReadRequest{}
	}
}

func waitForCompletion(t *testing.T, runtime *Reactor) {
	t.Helper()
	select {
	case <-runtime.Completions():
	case <-time.After(time.Second):
		t.Fatal("stream operation did not signal completion")
	}
}

func TestCanceledPendingReadPreservesDataForNextOperation(t *testing.T) {
	const handle uint64 = 1
	connection := newControlledReadConn()
	runtime := New(context.Background(), Options{
		InitialStreams: map[uint64]net.Conn{handle: connection},
	})
	defer runtime.Close()

	if err := runtime.StartRead(handle, 1, 4); err != nil {
		t.Fatalf("start first read: %v", err)
	}
	request := waitForReadRequest(t, connection)
	if err := runtime.CancelOperation(1); err != nil {
		t.Fatalf("cancel first read: %v", err)
	}
	if err := runtime.StartRead(handle, 2, 2); err != nil {
		t.Fatalf("start second read: %v", err)
	}
	request.result <- controlledReadResult{data: []byte("data")}

	waitForCompletion(t, runtime)
	data, err := runtime.TakeRead(2)
	if err != nil {
		t.Fatalf("take second read: %v", err)
	}
	if string(data) != "da" {
		t.Fatalf("second read data = %q, want da", data)
	}
	if err := runtime.StartRead(handle, 3, 2); err != nil {
		t.Fatalf("start third read: %v", err)
	}
	waitForCompletion(t, runtime)
	data, err = runtime.TakeRead(3)
	if err != nil {
		t.Fatalf("take third read: %v", err)
	}
	if string(data) != "ta" {
		t.Fatalf("third read data = %q, want ta", data)
	}
}

func TestCanceledCompletedReadPreservesDataForNextOperation(t *testing.T) {
	const handle uint64 = 1
	connection := newControlledReadConn()
	runtime := New(context.Background(), Options{
		InitialStreams: map[uint64]net.Conn{handle: connection},
	})
	defer runtime.Close()

	if err := runtime.StartRead(handle, 1, 4); err != nil {
		t.Fatalf("start first read: %v", err)
	}
	request := waitForReadRequest(t, connection)
	request.result <- controlledReadResult{data: []byte("data")}
	waitForCompletion(t, runtime)
	if err := runtime.CancelOperation(1); err != nil {
		t.Fatalf("cancel completed read: %v", err)
	}
	if err := runtime.StartRead(handle, 2, 4); err != nil {
		t.Fatalf("start second read: %v", err)
	}

	waitForCompletion(t, runtime)
	data, err := runtime.TakeRead(2)
	if err != nil {
		t.Fatalf("take second read: %v", err)
	}
	if string(data) != "data" {
		t.Fatalf("second read data = %q, want data", data)
	}
}

type blockingFirstWriteConn struct {
	firstStarted  chan struct{}
	secondStarted chan struct{}
	releaseFirst  chan struct{}
	closed        chan struct{}
	closeOnce     sync.Once
	mu            sync.Mutex
	writes        int
}

func newBlockingFirstWriteConn() *blockingFirstWriteConn {
	return &blockingFirstWriteConn{
		firstStarted:  make(chan struct{}),
		secondStarted: make(chan struct{}),
		releaseFirst:  make(chan struct{}),
		closed:        make(chan struct{}),
	}
}

func (connection *blockingFirstWriteConn) Read([]byte) (int, error) {
	<-connection.closed
	return 0, net.ErrClosed
}

func (connection *blockingFirstWriteConn) Write(payload []byte) (int, error) {
	connection.mu.Lock()
	connection.writes++
	write := connection.writes
	connection.mu.Unlock()

	switch write {
	case 1:
		close(connection.firstStarted)
		select {
		case <-connection.releaseFirst:
		case <-connection.closed:
			return 0, net.ErrClosed
		}
	case 2:
		close(connection.secondStarted)
	}
	return len(payload), nil
}

func (connection *blockingFirstWriteConn) Close() error {
	connection.closeOnce.Do(func() { close(connection.closed) })
	return nil
}

func (*blockingFirstWriteConn) LocalAddr() net.Addr  { return streamTestAddr("local") }
func (*blockingFirstWriteConn) RemoteAddr() net.Addr { return streamTestAddr("remote") }

func (*blockingFirstWriteConn) SetDeadline(time.Time) error      { return nil }
func (*blockingFirstWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (*blockingFirstWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestCanceledWriteKeepsFollowingWriteSerialized(t *testing.T) {
	const handle uint64 = 1
	connection := newBlockingFirstWriteConn()
	runtime := New(context.Background(), Options{
		InitialStreams: map[uint64]net.Conn{handle: connection},
	})
	defer runtime.Close()

	if err := runtime.StartWrite(handle, 1, []byte("first")); err != nil {
		t.Fatalf("start first write: %v", err)
	}
	select {
	case <-connection.firstStarted:
	case <-time.After(time.Second):
		t.Fatal("first stream write did not start")
	}
	if err := runtime.CancelOperation(1); err != nil {
		t.Fatalf("cancel first write: %v", err)
	}
	if err := runtime.StartWrite(handle, 2, []byte("second")); err != nil {
		t.Fatalf("start second write: %v", err)
	}

	select {
	case <-connection.secondStarted:
		t.Fatal("second stream write started before canceled write completed")
	case <-time.After(100 * time.Millisecond):
	}
	close(connection.releaseFirst)
	select {
	case <-connection.secondStarted:
	case <-time.After(time.Second):
		t.Fatal("second stream write did not start after first completed")
	}
	waitForCompletion(t, runtime)
	if err := runtime.TakeWrite(2); err != nil {
		t.Fatalf("take second write: %v", err)
	}
}

func TestClosedHandleCompletesQueuedStreamWrite(t *testing.T) {
	const handle uint64 = 1
	connection := newBlockingFirstWriteConn()
	runtime := New(context.Background(), Options{
		InitialStreams: map[uint64]net.Conn{handle: connection},
	})
	defer runtime.Close()

	if err := runtime.StartWrite(handle, 1, []byte("first")); err != nil {
		t.Fatalf("start first write: %v", err)
	}
	select {
	case <-connection.firstStarted:
	case <-time.After(time.Second):
		t.Fatal("first stream write did not start")
	}
	if err := runtime.StartWrite(handle, 2, []byte("second")); err != nil {
		t.Fatalf("start second write: %v", err)
	}
	if err := runtime.CloseHandle(handle); err != nil {
		t.Fatalf("close stream handle: %v", err)
	}

	waitForCompletion(t, runtime)
	if err := runtime.TakeWrite(2); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("queued write error = %v, want net.ErrClosed", err)
	}
}

type repeatReadConn struct {
	payload []byte
}

func (c *repeatReadConn) Read(b []byte) (int, error) {
	return copy(b, c.payload), nil
}

func (*repeatReadConn) Write(b []byte) (int, error)      { return len(b), nil }
func (*repeatReadConn) Close() error                     { return nil }
func (*repeatReadConn) LocalAddr() net.Addr              { return streamTestAddr("local") }
func (*repeatReadConn) RemoteAddr() net.Addr             { return streamTestAddr("remote") }
func (*repeatReadConn) SetDeadline(time.Time) error      { return nil }
func (*repeatReadConn) SetReadDeadline(time.Time) error  { return nil }
func (*repeatReadConn) SetWriteDeadline(time.Time) error { return nil }

func TestStreamReadReusesBufferAndReleasesOnClose(t *testing.T) {
	const handle uint64 = 1
	connection := newControlledReadConn()
	runtime := New(context.Background(), Options{
		InitialStreams: map[uint64]net.Conn{handle: connection},
	})
	defer runtime.Close()

	var firstPtr *byte
	for i := uint64(1); i <= 2; i++ {
		if err := runtime.StartRead(handle, i, 64); err != nil {
			t.Fatalf("start read %d: %v", i, err)
		}
		request := waitForReadRequest(t, connection)
		request.result <- controlledReadResult{data: []byte("hello")}
		waitForCompletion(t, runtime)

		var got []byte
		if err := runtime.TakeReadInto(i, func(chunk []byte, _ error) {
			if len(chunk) > 0 {
				if firstPtr == nil {
					firstPtr = &chunk[0]
				} else if &chunk[0] != firstPtr {
					t.Error("expected read buffer to be reused across operations")
				}
			}
			got = append(got, chunk...)
		}); err != nil {
			t.Fatalf("take read %d: %v", i, err)
		}
		if string(got) != "hello" {
			t.Fatalf("read %d = %q, want %q", i, string(got), "hello")
		}
	}

	runtime.mu.Lock()
	stream := runtime.streams[handle]
	if cap(stream.readBuf) < 64 {
		runtime.mu.Unlock()
		t.Fatalf("readBuf capacity = %d, want >= 64", cap(stream.readBuf))
	}
	runtime.mu.Unlock()

	if err := runtime.CloseHandle(handle); err != nil {
		t.Fatalf("close stream handle: %v", err)
	}
	runtime.mu.Lock()
	released := stream.readBuf == nil
	runtime.mu.Unlock()
	if !released {
		t.Fatalf("expected readBuf to be released after closing idle stream")
	}
}

func TestTakeReadIntoSupportsPartialReads(t *testing.T) {
	const handle uint64 = 1
	connection := newControlledReadConn()
	runtime := New(context.Background(), Options{
		InitialStreams: map[uint64]net.Conn{handle: connection},
	})
	defer runtime.Close()

	if err := runtime.StartRead(handle, 1, 5); err != nil {
		t.Fatalf("start first read: %v", err)
	}
	request := waitForReadRequest(t, connection)
	if err := runtime.CancelOperation(1); err != nil {
		t.Fatalf("cancel first read: %v", err)
	}
	if err := runtime.StartRead(handle, 2, 2); err != nil {
		t.Fatalf("start second read: %v", err)
	}
	if err := runtime.StartRead(handle, 3, 3); err != nil {
		t.Fatalf("start third read: %v", err)
	}
	request.result <- controlledReadResult{data: []byte("abcde")}

	waitForCompletion(t, runtime)
	var first, second string
	if err := runtime.TakeReadInto(2, func(chunk []byte, _ error) {
		first = string(chunk)
	}); err != nil {
		t.Fatalf("take second read: %v", err)
	}
	if err := runtime.TakeReadInto(3, func(chunk []byte, _ error) {
		second = string(chunk)
	}); err != nil {
		t.Fatalf("take third read: %v", err)
	}
	if first != "ab" || second != "cde" {
		t.Fatalf("partial reads = (%q, %q), want (%q, %q)", first, second, "ab", "cde")
	}
}

func BenchmarkStreamRead64KiB(b *testing.B) {
	const handle uint64 = 1
	conn := &repeatReadConn{payload: make([]byte, 1400)}
	r := New(context.Background(), Options{
		InitialStreams: map[uint64]net.Conn{handle: conn},
	})
	defer r.Close()
	dst := make([]byte, 65536)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		op := uint64(i + 1)
		if err := r.StartRead(handle, op, 65536); err != nil {
			b.Fatal(err)
		}
		for {
			n := 0
			err := r.TakeReadInto(op, func(chunk []byte, _ error) {
				n = copy(dst, chunk)
			})
			if err == ErrPending {
				<-r.Completions()
				continue
			}
			if err != nil || n != 1400 {
				b.Fatalf("TakeReadInto: len=%d err=%v", n, err)
			}
			break
		}
	}
}
