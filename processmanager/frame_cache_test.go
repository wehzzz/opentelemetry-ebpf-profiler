// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func testCacheKey(pid libpf.PID, id uint64) frameCacheKey {
	return frameCacheKey{
		pid:  pid,
		data: [3]uint64{libpf.NewEbpfFrameHeader(libpf.NativeFrame, 0, 2, id), id*17 + 1, id % 5},
	}
}

func TestFrameCacheSingleMultiAndUpdate(t *testing.T) {
	_, err := newFrameCache(0)
	require.Error(t, err)

	fc, err := newFrameCache(8)
	require.NoError(t, err)
	tbl := fc.ActiveTable()

	id1 := tbl.Append(&libpf.Frame{Type: libpf.GoFrame, FunctionName: libpf.Intern("f1")})
	id2 := tbl.Append(&libpf.Frame{Type: libpf.HotSpotFrame, FunctionName: libpf.Intern("f2")})
	id3 := tbl.Append(&libpf.Frame{Type: libpf.HotSpotFrame, FunctionName: libpf.Intern("f3")})

	k := testCacheKey(1, 1)
	fc.Add(&k, []libpf.FrameID{id1})
	fc.Add(&k, []libpf.FrameID{id2, id3}) // transition single -> multi keeps Len == 1
	assert.Equal(t, 1, fc.Len())

	dst := libpf.NewFrames(tbl, 4)
	require.True(t, fc.AppendTo(&k, &dst))
	assert.Equal(t, []libpf.FrameID{id2, id3}, dst.IDs())

	fc.Add(&k, []libpf.FrameID{id1}) // transition multi -> single keeps Len == 1
	assert.Equal(t, 1, fc.Len())
	dst = libpf.NewFrames(tbl, 4)
	require.True(t, fc.AppendTo(&k, &dst))
	assert.Equal(t, []libpf.FrameID{id1}, dst.IDs())
}

func TestFrameCacheEpochRotationAndTraceHash(t *testing.T) {
	fc, err := newFrameCache(4)
	require.NoError(t, err)
	fc.maxFrames = 10

	var k0 frameCacheKey
	for i := range 4 {
		k := testCacheKey(1, uint64(i+1))
		id := fc.ActiveTable().Append(&libpf.Frame{
			Type:            libpf.GoFrame,
			AddressOrLineno: libpf.AddressOrLineno(0x400000 + i*16),
			FunctionName:    libpf.Intern(fmt.Sprintf("pkg.Fn_%d", i)),
		})
		fc.Add(&k, []libpf.FrameID{id})
		if i == 0 {
			k0 = k
		}
	}
	require.Equal(t, 4, fc.Len())

	// Extra keys beyond capacity are skipped mid-trace until MaybeRotate runs.
	kExtra := testCacheKey(1, 99)
	fc.Add(&kExtra, []libpf.FrameID{1})
	assert.Equal(t, 4, fc.Len())

	oldTable := fc.ActiveTable()
	trOld := &libpf.Trace{Frames: libpf.NewFrames(oldTable, 1)}
	require.True(t, fc.AppendTo(&k0, &trOld.Frames))
	oldHash := trOld.Hash()

	fc.MaybeRotate()
	require.NotSame(t, oldTable, fc.ActiveTable())
	assert.Zero(t, fc.Len())

	// Old trace remains valid and identical frame in new epoch hashes identically.
	assert.Equal(t, "pkg.Fn_0", trOld.Frames.At(0).FunctionName.String())
	trNew := &libpf.Trace{Frames: libpf.NewFrames(fc.ActiveTable(), 1)}
	trNew.Frames.Append(&libpf.Frame{
		Type:            libpf.GoFrame,
		AddressOrLineno: 0x400000,
		FunctionName:    libpf.Intern("pkg.Fn_0"),
	})
	assert.Equal(t, oldHash, trNew.Hash())
}
