// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
)

func TestStringInternClonesTransientBuffer(t *testing.T) {
	buf := []byte("hello-world")
	s := Intern(pfunsafe.ToString(buf))
	buf[0] = 'X'
	assert.Equal(t, "hello-world", s.String())
	assert.Equal(t, NullString, Intern(""))
	assert.Empty(t, NullString.String())
}

func TestFrameTableDedupAndEdgeCases(t *testing.T) {
	tbl := NewFrameTable()
	m1 := NewFrameMapping(FrameMappingData{
		File: NewFrameMappingFile(FrameMappingFileData{
			FileID:     NewFileID(10, 20),
			FileName:   Intern("/usr/lib/libfoo.so"),
			GnuBuildID: "gnu-1234",
			GoBuildID:  "go-5678",
		}),
		Start: 0x400000, End: 0x500000, FileOffset: 0x1000,
	})
	f1 := Frame{
		Type: GoFrame, AddressOrLineno: 0x401234, Mapping: m1,
		FunctionName: Intern("pkg.DoWork"), SourceFile: Intern("pkg/work.go"),
		SourceLine: 42, SourceColumn: 7, FunctionOffset: 12,
	}

	id1 := tbl.Append(&f1)
	assert.Equal(t, id1, tbl.Append(&f1))
	assert.Equal(t, 1, tbl.Len())
	assert.Equal(t, f1, tbl.Frame(id1))

	// Valid mapping with zero FrameMappingFile must not panic.
	fNoFile := Frame{
		Type:            NativeFrame,
		AddressOrLineno: 0x1050,
		Mapping:         NewFrameMapping(FrameMappingData{Start: 0x1000, End: 0x2000}),
	}
	assert.Equal(t, fNoFile, tbl.Frame(tbl.Append(&fNoFile)))

	// Strings exceeding the 256-byte fast-path hash buffer fall back cleanly.
	fLong := Frame{
		Type:         PythonFrame,
		FunctionName: Intern(strings.Repeat("a", 300)),
		SourceFile:   Intern(strings.Repeat("b", 300)),
		SourceLine:   99,
	}
	assert.Equal(t, fLong, tbl.Frame(tbl.Append(&fLong)))
}

func TestTraceHashAcrossEpochsAndDeepStacks(t *testing.T) {
	build := func(n int) TraceHash {
		tr := &Trace{
			Frames:       NewFrames(NewFrameTable(), n),
			CustomLabels: map[String]String{Intern("env"): Intern("prod")},
		}
		for i := range n {
			tr.Frames.Append(&Frame{
				Type: NativeFrame, AddressOrLineno: AddressOrLineno(0x1000 + i*8),
				FunctionName: Intern(fmt.Sprintf("fn_%d", i)),
			})
		}
		return tr.Hash()
	}
	for _, depth := range []int{20, 48, 70} {
		h1, h2 := build(depth), build(depth)
		assert.Equal(t, h1, h2, "depth %d", depth)
	}
	assert.NotEqual(t, build(64), build(65))
}

func readTableSnapshot(tbl *FrameTable, ids []FrameID) {
	for _, id := range ids {
		_ = tbl.HashOf(id)
		rec := tbl.Record(id)
		_ = tbl.String(rec.FuncNameID)
		if rec.MappingID != 0 {
			_ = tbl.String(tbl.Mapping(rec.MappingID).FileNameID)
		}
	}
}

func runTableReader(tbl *FrameTable, mu *sync.Mutex, published *[]FrameID, done <-chan struct{}) {
	for {
		mu.Lock()
		snap := append([]FrameID(nil), (*published)...)
		mu.Unlock()
		readTableSnapshot(tbl, snap)
		select {
		case <-done:
			return
		default:
		}
	}
}

func runTableWriter(tbl *FrameTable, worker int, mu *sync.Mutex, published *[]FrameID) {
	for i := range 600 {
		m := NewFrameMapping(FrameMappingData{
			File: NewFrameMappingFile(FrameMappingFileData{
				FileID:   NewFileID(uint64(i%16+1), uint64(worker)),
				FileName: Intern(fmt.Sprintf("/lib/bin_%d.so", i%16)),
			}),
			Start: 0x1000, End: 0x9000,
		})
		id := tbl.Append(&Frame{
			Type: GoFrame, AddressOrLineno: AddressOrLineno(worker*10000 + i),
			Mapping: m, FunctionName: StringFromOwned(fmt.Sprintf("pkg.Fn_%d_%d", worker, i)),
		})
		if i%16 == 0 {
			mu.Lock()
			*published = append(*published, id)
			mu.Unlock()
		}
	}
}

// TestFrameTableConcurrentWritersAndReaders verifies FrameTable thread safety
// under concurrent Appends across chunk boundaries and lock-free readers (-race).
func TestFrameTableConcurrentWritersAndReaders(t *testing.T) {
	tbl := NewFrameTable()
	var mu sync.Mutex
	var published []FrameID
	done := make(chan struct{})

	var readers sync.WaitGroup
	for range 3 {
		readers.Go(func() { runTableReader(tbl, &mu, &published, done) })
	}
	var writers sync.WaitGroup
	for w := range 2 {
		writers.Go(func() { runTableWriter(tbl, w, &mu, &published) })
	}
	writers.Wait()
	close(done)
	readers.Wait()

	require.Equal(t, 1200, tbl.Len())
	assert.Equal(t, GoFrame, tbl.Frame(FrameID(600)).Type)
}
