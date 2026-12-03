package hostabi

import "testing"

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

func TestEnvironmentStoreConcurrentStoreTake(t *testing.T) {
	store := newEnvironmentStore()
	const rounds = 200
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < rounds; i++ {
			store.Store(1, []byte("0123456789abcdef"))
		}
	}()
	for i := 0; i < rounds; i++ {
		if update, ok := store.Take(1, 0); ok && len(update.payload) != 0 && string(update.payload) != "0123456789abcdef" {
			t.Fatalf("torn payload: %q", update.payload)
		}
	}
	<-done
}
