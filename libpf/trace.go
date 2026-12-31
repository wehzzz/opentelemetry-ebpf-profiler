// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf // import "go.opentelemetry.io/ebpf-profiler/libpf"

import (
	"encoding/binary"
	"hash/maphash"
	"iter"
	"unique"

	"github.com/zeebo/xxh3"

	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/stringutil"
)

const commLen = 16

// Comm is the fixed-size process command name buffer supplied by the kernel.
type Comm struct {
	buffer [commLen]uint8
}

// NewComm returns a Comm that preserves the full fixed-size kernel buffer.
func NewComm(buffer [commLen]uint8) Comm {
	return Comm{buffer: buffer}
}

// NewCommFromString returns a Comm initialized from str.
func NewCommFromString(str string) Comm {
	var buffer [commLen]uint8
	copy(buffer[:], str)
	return NewComm(buffer)
}

// String converts Comm's NUL-terminated fixed-size buffer into a Go string.
func (c Comm) String() string {
	return string(stringutil.CString(c.buffer[:]))
}

// FrameMappingFileData represents a backing file for a memory mapping.
type FrameMappingFileData struct {
	// FileID is the hash of the file.
	FileID FileID
	// FileName is the base filename of the executable.
	FileName String
	// GnuBuildID is the GNU build ID from .note.gnu.build-id, if any.
	GnuBuildID string
	// GoBuildID is the Go build ID from .note.go.buildid, if any.
	GoBuildID string
}

// FrameMappingFile is an interned FrameMappingFileData reference.
type FrameMappingFile struct {
	value unique.Handle[FrameMappingFileData]
}

// NewFrameMappingFile interns given FrameMappingFileData.
func NewFrameMappingFile(data FrameMappingFileData) FrameMappingFile {
	return FrameMappingFile{value: unique.Make(data)}
}

// Value returns the dereferences FrameMappingFileData.
func (fmf FrameMappingFile) Value() FrameMappingFileData {
	return fmf.value.Value()
}

// FrameMappingData contains file backed mapping data.
type FrameMappingData struct {
	// File is a reference to data about the backing file.
	File FrameMappingFile
	// Start contains the mapping start address (file virtual address).
	Start Address
	// End contains the mapping end address (file virtual address).
	End Address
	// FileOffset is the offset within the file for this mapping.
	FileOffset uint64
}

// FrameMapping is an interned FrameMappingData reference.
type FrameMapping struct {
	value unique.Handle[FrameMappingData]
}

// NewFrameMapping interns given FrameMappingData.
func NewFrameMapping(data FrameMappingData) FrameMapping {
	return FrameMapping{value: unique.Make(data)}
}

// Valid determines if the FrameMapping is valid.
func (fmf FrameMapping) Valid() bool {
	return fmf != FrameMapping{}
}

// Value returns the dereferenced FrameMappingData.
// This can be done only if it the FrameMapping is Valid.
func (fmf FrameMapping) Value() FrameMappingData {
	return fmf.value.Value()
}

// Frame represents one frame in a stack trace.
type Frame struct {
	// FunctionName is the name of the function for the frame.
	FunctionName String
	// SourceFile is the source code file name for the frame.
	SourceFile String
	// Mapping is a reference to the mapping data to which this Frame corresponds to.
	// Available only for frames executing on a file backed memory mapping.
	Mapping FrameMapping
	// SourceLine is the source code level line number of this frame.
	SourceLine SourceLineno
	// SourceColumn is the source code level column number of this frame.
	SourceColumn SourceColumn
	// An address in ELF VA space (native frame) or line number (interpreted frame).
	AddressOrLineno AddressOrLineno
	// FunctionOffset is the line offset from function start line for the frame.
	FunctionOffset uint32
	// Type is the frame type.
	Type FrameType
}

// Frames is a sequence of frames backed by a single FrameTable.
// The zero value is empty and ready to use: calling Append lazily creates a
// standalone FrameTable.
type Frames struct {
	table *FrameTable
	ids   []FrameID
}

// NewFrames creates a Frames bound to table with initial slice capacity.
func NewFrames(table *FrameTable, capacity int) Frames {
	var ids []FrameID
	if capacity > 0 {
		ids = make([]FrameID, 0, capacity)
	}
	return Frames{table: table, ids: ids}
}

// MakeFrames creates a standalone Frames with initial slice capacity.
func MakeFrames(capacity int) Frames {
	return NewFrames(NewFrameTable(), capacity)
}

// Append interns frame into the backing FrameTable and appends its FrameID.
func (frames *Frames) Append(frame *Frame) {
	if frames.table == nil {
		frames.table = NewFrameTable()
	}
	frames.ids = append(frames.ids, frames.table.Append(frame))
}

// AppendID appends an already-interned FrameID belonging to frames.Table().
func (frames *Frames) AppendID(id FrameID) {
	frames.ids = append(frames.ids, id)
}

// AppendIDs appends already-interned FrameIDs belonging to frames.Table().
func (frames *Frames) AppendIDs(ids []FrameID) {
	frames.ids = append(frames.ids, ids...)
}

// Len returns the number of frames in the sequence.
func (frames Frames) Len() int {
	return len(frames.ids)
}

// At reconstructs and returns the i-th Frame value.
func (frames Frames) At(i int) Frame {
	return frames.table.Frame(frames.ids[i])
}

// All returns an iterator over the reconstructed Frame values.
func (frames Frames) All() iter.Seq[Frame] {
	return func(yield func(Frame) bool) {
		for _, id := range frames.ids {
			if !yield(frames.table.Frame(id)) {
				return
			}
		}
	}
}

// Table returns the backing FrameTable, or nil if frames is empty and unbound.
func (frames Frames) Table() *FrameTable {
	return frames.table
}

// IDs returns the dense FrameID slice referencing Table().
func (frames Frames) IDs() []FrameID {
	return frames.ids
}

// Trace represents a stack trace.
type Trace struct {
	CustomLabels map[String]String
	Frames       Frames

	// cachedHash memoizes the result of Hash().
	// InvalidTraceHash means the hash has not been computed yet.
	cachedHash TraceHash
}

var customLabelHashSeed = maphash.MakeSeed()

// traceHashSmallCap and traceHashStackCap size two-tier stack buffers for
// Trace.Hash so common <=32-frame traces zero half the stack bytes of 64-frame
// traces while avoiding heap allocations up to 64 frames.
const (
	traceHashSmallCap   = 32
	traceHashStackCap   = 64
	traceHashLabelExtra = 2 // 16 bytes >= 9-byte label tail (8B hash + 1B tag)
	bytesPerHashWord    = 8
	labelTailBytes      = bytesPerHashWord + 1
	labelDomainTag      = 1
)

// Hash returns a cached hash of the frames and custom labels for internal use.
// Mutations after the first call are not reflected.
func (t *Trace) Hash() TraceHash {
	if t.cachedHash != InvalidTraceHash {
		return t.cachedHash
	}
	frameCount := len(t.Frames.ids)
	hasLabels := len(t.CustomLabels) > 0

	var labelsHash uint64
	if hasLabels {
		// XOR makes label order irrelevant; map keys are unique.
		for key, value := range t.CustomLabels {
			labelsHash ^= maphash.Comparable(customLabelHashSeed, [2]String{key, value})
		}
	}

	var digest xxh3.Uint128
	switch {
	case frameCount <= traceHashSmallCap:
		var stackWords [traceHashSmallCap + traceHashLabelExtra]uint64
		digest = hashFrameIDs(stackWords[:], t.Frames, hasLabels, labelsHash)
	case frameCount <= traceHashStackCap:
		var stackWords [traceHashStackCap + traceHashLabelExtra]uint64
		digest = hashFrameIDs(stackWords[:], t.Frames, hasLabels, labelsHash)
	default:
		words := make([]uint64, frameCount+traceHashLabelExtra)
		digest = hashFrameIDs(words, t.Frames, hasLabels, labelsHash)
	}

	traceHash := NewTraceHash(digest.Hi, digest.Lo)
	t.cachedHash = traceHash
	return traceHash
}

func hashFrameIDs(
	words []uint64,
	frames Frames,
	hasLabels bool,
	labelsHash uint64,
) xxh3.Uint128 {
	ids := frames.ids
	frameCount := len(ids)
	if frameCount > 0 {
		// One atomic directory load for the entire stack trace.
		chunks := *frames.table.hashes.dir.Load()
		_ = words[frameCount-1]
		for i, id := range ids {
			idx := uint32(id) - 1
			words[i] = chunks[idx>>chunkShift][idx&chunkMask]
		}
	}
	total := frameCount * bytesPerHashWord
	buf := pfunsafe.FromSlice(words)
	if hasLabels {
		binary.LittleEndian.PutUint64(buf[total:], labelsHash)
		// Odd-byte domain tag ensures a trace with labels (length 8*n+9) can
		// never collide with any label-less trace (length 8*m).
		buf[total+bytesPerHashWord] = labelDomainTag
		total += labelTailBytes
	}
	return xxh3.Hash128(buf[:total])
}

type EbpfFrame []uint64

// The below code must match ebpf tracemgmt.h frame_header() layout.

// NewEbpfFrameHeader creates the first word of an eBPF frame.
// Typically used for testing and synthetic cache keys only.
func NewEbpfFrameHeader(ty FrameType, ff FrameFlags, l uint8, data uint64) uint64 {
	val := uint64(ty) << 60
	val |= uint64(ff) << 56
	val |= uint64(l) << 52
	return val | data
}

// NewEbpfFrame creates a new EbpfFrame slice with given header information.
// Typically used for testing only.
func NewEbpfFrame(ty FrameType, ff FrameFlags, l uint8, data uint64) []uint64 {
	ef := make([]uint64, l)
	ef[0] = NewEbpfFrameHeader(ty, ff, l, data)
	return ef
}

func (f EbpfFrame) Type() FrameType {
	return FrameType(f[0] >> 60)
}

func (f EbpfFrame) Flags() FrameFlags {
	return FrameFlags((f[0] >> 56) & 0xf)
}

func (f EbpfFrame) Length() uint8 {
	return uint8(f[0]>>52) & 0xf
}

func (f EbpfFrame) Data() uint64 {
	return uint64(f[0]) & 0xfffffffffffff
}

func (f EbpfFrame) Variable(ndx int) uint64 {
	return f[ndx+1]
}

// ThreadLabels contains per-thread custom labels with interned keys and values.
type ThreadLabels map[String]String

// ThreadLabelDecoder decodes a per-thread custom-label payload into labels plus a
// count of entries it could not decode. Implementations must be
// concurrency-safe, and DecodeLabels must not retain or alias data, which
// points into a reused ring buffer. The returned map belongs to the caller,
// which may mutate it.
type ThreadLabelDecoder interface {
	DecodeLabels(data []byte) (labels ThreadLabels, dropped int)
}
