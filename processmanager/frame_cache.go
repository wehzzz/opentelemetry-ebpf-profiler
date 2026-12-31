// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"errors"
	"slices"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

const (
	// rotateFrameFactor bounds the active FrameTable to 2x the cache capacity
	// (with a floor of minRotateFrames) to cap memory across uncached or
	// deduplicated frames.
	rotateFrameFactor = 2
	minRotateFrames   = 4096
)

// frameCache caches eBPF frame symbolization results for the active epoch.
//
// Each epoch pairs one immutable-per-slot libpf.FrameTable with two maps keyed
// by raw eBPF frame keys:
//   - single stores the common 1-frame case (native, kernel, Go, Python, ...)
//     with zero Go pointers (noscan).
//   - multi stores inlined multi-frame results (HotSpot, V8) and empty entries.
//
// When the cache or table reaches its budget at a trace boundary, MaybeRotate
// allocates a fresh FrameTable and clears both maps. Already-reported traces
// retain a pointer to their own FrameTable until exported by the reporter.
//
// Not concurrency-safe: ProcessManager accesses frameCache exclusively from
// its single trace worker goroutine (or HandleTraceSync).
type frameCache struct {
	table      *libpf.FrameTable
	single     map[frameCacheKey]libpf.FrameID
	multi      map[frameCacheKey][]libpf.FrameID
	maxEntries int
	maxFrames  int
}

func newFrameCache(capacity uint32) (*frameCache, error) {
	if capacity == 0 {
		return nil, errors.New("capacity must be positive")
	}
	maxEntries := int(capacity)
	return &frameCache{
		table:      libpf.NewFrameTable(),
		single:     make(map[frameCacheKey]libpf.FrameID, min(maxEntries, minRotateFrames)),
		maxEntries: maxEntries,
		maxFrames:  max(maxEntries*rotateFrameFactor, minRotateFrames),
	}, nil
}

// ActiveTable returns the current epoch's FrameTable.
func (c *frameCache) ActiveTable() *libpf.FrameTable { return c.table }

// Len returns the number of cached entries in the current epoch.
func (c *frameCache) Len() int { return len(c.single) + len(c.multi) }

// MaybeRotate starts a fresh epoch when the cache or FrameTable reached its
// capacity budget. Call only at trace boundaries so every trace belongs to one
// FrameTable.
func (c *frameCache) MaybeRotate() {
	if c.Len() < c.maxEntries && c.table.Len() < c.maxFrames {
		return
	}
	c.table = libpf.NewFrameTable()
	clear(c.single)
	clear(c.multi)
}

// AppendTo looks up key and appends its cached FrameIDs into dst on hit.
func (c *frameCache) AppendTo(key *frameCacheKey, dst *libpf.Frames) bool {
	if id, ok := c.single[*key]; ok {
		dst.AppendID(id)
		return true
	}
	if len(c.multi) > 0 {
		if ids, ok := c.multi[*key]; ok {
			dst.AppendIDs(ids)
			return true
		}
	}
	return false
}

// Add inserts or updates key with FrameIDs belonging to ActiveTable().
// Once full during an in-flight trace, new keys are skipped until MaybeRotate
// swaps epochs before the next trace.
func (c *frameCache) Add(key *frameCacheKey, ids []libpf.FrameID) {
	cacheKey := *key
	_, inSingle := c.single[cacheKey]
	_, inMulti := c.multi[cacheKey]
	if !inSingle && !inMulti && c.Len() >= c.maxEntries {
		return
	}

	if len(ids) == 1 {
		if inMulti {
			delete(c.multi, cacheKey)
		}
		c.single[cacheKey] = ids[0]
		return
	}
	if inSingle {
		delete(c.single, cacheKey)
	}
	if c.multi == nil {
		c.multi = make(map[frameCacheKey][]libpf.FrameID)
	}
	c.multi[cacheKey] = slices.Clone(ids)
}
