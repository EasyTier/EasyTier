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
