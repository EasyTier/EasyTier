package hostabi

import (
	"context"
	"sync"

	"github.com/metacubex/wazero/api"
)

// environmentStore keeps the latest versioned environment snapshot per guest
// instance handle. The guest pulls it from take_environment_update during its
// drive loop; the host never writes guest memory for an update until asked.
type environmentStore struct {
	mu     sync.RWMutex
	latest map[uint64]environmentUpdate
}

type environmentUpdate struct {
	generation uint64
	payload    []byte
}

func newEnvironmentStore() *environmentStore {
	return &environmentStore{latest: make(map[uint64]environmentUpdate)}
}

func (store *environmentStore) Store(handle uint64, payload []byte) {
	store.mu.Lock()
	defer store.mu.Unlock()
	entry := store.latest[handle]
	entry.generation++
	entry.payload = append(entry.payload[:0], payload...)
	store.latest[handle] = entry
}

func (store *environmentStore) Take(handle, lastGeneration uint64) (environmentUpdate, bool) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	entry, ok := store.latest[handle]
	if !ok || entry.generation <= lastGeneration {
		return environmentUpdate{}, false
	}
	// Copy under the lock: a concurrent Store reuses entry.payload[:0], so
	// returning the slice would let the guest write a torn/overwritten payload.
	return environmentUpdate{generation: entry.generation, payload: append([]byte(nil), entry.payload...)}, true
}

func (adapter *Adapter) StoreEnvironment(handle uint64, payload []byte) {
	adapter.environment.Store(handle, payload)
}

func (adapter *Adapter) takeEnvironmentUpdateFunction() api.GoModuleFunction {
	return api.GoModuleFunc(func(
		_ context.Context,
		module api.Module,
		stack []uint64,
	) {
		stack[0] = api.EncodeI32(adapter.takeEnvironmentUpdate(
			module,
			stack[0],
			stack[1],
			api.DecodeU32(stack[2]),
			api.DecodeU32(stack[3]),
		))
	})
}

func (adapter *Adapter) takeEnvironmentUpdate(
	module api.Module,
	handle uint64,
	lastGeneration uint64,
	buffer uint32,
	bufferLength uint32,
) int32 {
	update, ok := adapter.environment.Take(handle, lastGeneration)
	if !ok {
		return 0
	}
	if uint64(len(update.payload)) > uint64(bufferLength) {
		return statusInvalid
	}
	if !module.Memory().Write(buffer, update.payload) {
		return statusMemory
	}
	return int32(len(update.payload))
}

var takeEnvironmentUpdateParameterTypes = []api.ValueType{
	api.ValueTypeI64, // handle
	api.ValueTypeI64, // last_generation
	api.ValueTypeI32, // buffer
	api.ValueTypeI32, // buffer_len
}
