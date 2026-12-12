package hostabi

import (
	"context"
	"encoding/binary"
	"math"
	"testing"

	"github.com/easytier/easytier/easytier-go/internal/reactor"
)

func TestEnvironmentStoreGeneration(t *testing.T) {
	store := newEnvironmentStore()
	if _, ok := store.Take(1, 0); ok {
		t.Fatal("empty store must not return an update")
	}
	store.Store(1, []byte("one"))
	update, ok := store.Take(1, 0)
	if !ok || string(update.payload) != "one" || update.generation != 1 {
		t.Fatalf("first update = %+v ok=%v", update, ok)
	}
	if _, ok := store.Take(1, 1); ok {
		t.Fatal("same generation must not be resent")
	}
	store.Store(1, []byte("two"))
	update, ok = store.Take(1, 1)
	if !ok || string(update.payload) != "two" || update.generation != 2 {
		t.Fatalf("second update = %+v ok=%v", update, ok)
	}
	if _, ok := store.Take(2, 0); ok {
		t.Fatal("unknown handle must not return an update")
	}
}

func TestEnvironmentStoreTakeCopiesPayload(t *testing.T) {
	store := newEnvironmentStore()
	store.Store(1, []byte("one"))
	first, ok := store.Take(1, 0)
	if !ok || string(first.payload) != "one" {
		t.Fatalf("first take = %+v ok=%v", first, ok)
	}
	store.Store(1, []byte("two"))
	if string(first.payload) != "one" {
		t.Fatalf("Take payload was mutated in place: %q", first.payload)
	}
}

func TestEnvironmentUpdateCoalescesGenerations(t *testing.T) {
	ctx := context.Background()
	hostReactor := reactor.New(ctx, reactor.Options{})
	defer hostReactor.Close()
	module := instantiateProbe(t, ctx, hostReactor)
	adapter, err := New(hostReactor)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{"first", "latest"} {
		if err := adapter.StoreEnvironment(1, []byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.StoreEnvironment(1, make([]byte, maxEnvironmentPayload+1)); err == nil {
		t.Fatal("oversized update was accepted")
	}
	if size := adapter.takeEnvironmentUpdate(module, 1, 0, 0, 14); size != 14 {
		t.Fatalf("take returned %d, want 14", size)
	}
	frame, ok := module.Memory().Read(0, 14)
	if !ok || binary.LittleEndian.Uint64(frame) != 2 || string(frame[8:]) != "latest" {
		t.Fatalf("unexpected update frame: %x", frame)
	}
	if size := adapter.takeEnvironmentUpdate(module, 1, 2, 0, 14); size != 0 {
		t.Fatalf("current generation returned %d bytes", size)
	}
	adapter.DropEnvironment(1)
	if _, ok := adapter.environment.Take(1, 0); ok {
		t.Fatal("dropped instance retained its update")
	}
}

func TestEnvironmentGenerationDoesNotWrap(t *testing.T) {
	store := newEnvironmentStore()
	store.latest[1] = environmentUpdate{generation: math.MaxUint64}
	if err := store.Store(1, []byte("overflow")); err == nil {
		t.Fatal("environment generation wrapped")
	}
}

func TestEnvironmentStoreConcurrentStoreTake(t *testing.T) {
	store := newEnvironmentStore()
	const rounds = 200
	done := make(chan struct{})
	go func() {
		defer close(done)
		for generation := uint64(1); generation <= rounds; generation++ {
			var payload [8]byte
			binary.LittleEndian.PutUint64(payload[:], generation)
			if err := store.Store(1, payload[:]); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for attempt := 0; attempt < rounds; attempt++ {
		if update, ok := store.Take(1, 0); ok && binary.LittleEndian.Uint64(update.payload) != update.generation {
			t.Fatalf("inconsistent update: %+v", update)
		}
	}
	<-done
	if update, ok := store.Take(1, 0); !ok || update.generation != rounds || binary.LittleEndian.Uint64(update.payload) != rounds {
		t.Fatalf("last update = %+v", update)
	}
}
