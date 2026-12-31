// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf // import "go.opentelemetry.io/ebpf-profiler/libpf"

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/zeebo/xxh3"
)

// FrameID identifies a frame stored in a FrameTable (1-based; 0 = invalid).
type FrameID uint32

// InvalidFrameID represents the absence of a frame in a FrameTable.
const InvalidFrameID FrameID = 0

// MappingID identifies a mapping stored in a FrameTable (1-based; 0 = absent).
type MappingID uint32

// StringID identifies a string stored in a FrameTable (1-based; 0 = empty).
type StringID uint32

const (
	chunkShift = 8 // 256 entries per fixed chunk (12 KiB records, 2 KiB hashes)
	chunkSize  = 1 << chunkShift
	chunkMask  = chunkSize - 1

	frameHashStackBytes = 256
	frameIndexMinCap    = 64
	frameIndexLoadScale = 2 // keep load <= 50%
	initialMappingCap   = 16
)

// FrameRecord stores the value fields of a Frame inside a FrameTable.
// All references are dense uint32 IDs so FrameRecord chunks are noscan (ptrdata == 0).
type FrameRecord struct {
	AddressOrLineno AddressOrLineno
	SourceLine      SourceLineno
	SourceColumn    SourceColumn
	FunctionOffset  uint32
	MappingID       MappingID
	FuncNameID      StringID
	SourceFileID    StringID
	Type            FrameType
}

// MappingRecord stores the unpacked fields of a FrameMapping inside a FrameTable.
// All string fields are dense StringIDs so MappingRecord chunks are noscan (ptrdata == 0).
type MappingRecord struct {
	FileID     FileID
	Start      Address
	End        Address
	FileOffset uint64
	FileNameID StringID
	GnuBuildID StringID
	GoBuildID  StringID
	HasFile    bool
}

var (
	_ [48]byte = [unsafe.Sizeof(FrameRecord{})]byte{}
	_ [56]byte = [unsafe.Sizeof(MappingRecord{})]byte{}
)

// chunkedSlice is an append-only, lock-free-read fixed-chunk slice.
// Writers hold FrameTable.mu and publish new chunks atomically via dir;
// already-written chunk elements are immutable forever.
type chunkedSlice[T any] struct {
	dir   atomic.Pointer[[]*[chunkSize]T]
	count atomic.Uint32
}

func (s *chunkedSlice[T]) len() int {
	return int(s.count.Load())
}

func (s *chunkedSlice[T]) get(id uint32) T {
	idx := id - 1
	chunks := *s.dir.Load()
	return chunks[idx>>chunkShift][idx&chunkMask]
}

func (s *chunkedSlice[T]) ptr(id uint32) *T {
	idx := id - 1
	chunks := *s.dir.Load()
	return &chunks[idx>>chunkShift][idx&chunkMask]
}

func (s *chunkedSlice[T]) push(val T) uint32 {
	idx := s.count.Load()
	chunkIdx, off := int(idx>>chunkShift), idx&chunkMask
	var chunks []*[chunkSize]T
	if p := s.dir.Load(); p != nil {
		chunks = *p
	}
	if chunkIdx >= len(chunks) {
		next := make([]*[chunkSize]T, chunkIdx+1)
		copy(next, chunks)
		chunk := new([chunkSize]T)
		chunk[off] = val
		next[chunkIdx] = chunk
		s.dir.Store(&next)
	} else {
		chunks[chunkIdx][off] = val
	}
	newID := idx + 1
	s.count.Store(newID)
	return newID
}

// FrameTable is an epoch-scoped, concurrency-safe, append-only table of
// symbolized frames, mappings, and strings.
//
// Append is serialized by mu (only called on cache misses); all read methods
// (Len, MappingLen, StringLen, HashOf, Record, Mapping, String, Frame) are
// lock-free and safe to call concurrently from any goroutine.
type FrameTable struct {
	hashes   chunkedSlice[uint64]
	records  chunkedSlice[FrameRecord]
	mappings chunkedSlice[MappingRecord]
	strings  chunkedSlice[string]

	// Protected by mu (accessed only during Append).
	mu              sync.Mutex
	frameIndex      []uint32 // open-addressed FrameID table (noscan, 0 = empty)
	mappingByHandle map[FrameMapping]MappingID
	stringToID      map[string]StringID
}

// NewFrameTable creates an empty FrameTable. Chunks are allocated lazily on first Append.
func NewFrameTable() *FrameTable {
	return &FrameTable{}
}

// Len returns the number of frames stored in the table.
func (t *FrameTable) Len() int {
	if t == nil {
		return 0
	}
	return t.records.len()
}

// MappingLen returns the number of mappings stored in the table.
func (t *FrameTable) MappingLen() int {
	if t == nil {
		return 0
	}
	return t.mappings.len()
}

// StringLen returns the number of strings stored in the table.
func (t *FrameTable) StringLen() int {
	if t == nil {
		return 0
	}
	return t.strings.len()
}

// HashOf returns the precomputed deterministic 64-bit content hash for a valid FrameID (> 0).
func (t *FrameTable) HashOf(id FrameID) uint64 {
	return t.hashes.get(uint32(id))
}

// Record returns the stored FrameRecord for a valid FrameID (> 0).
func (t *FrameTable) Record(id FrameID) FrameRecord {
	return t.records.get(uint32(id))
}

// Mapping returns the unpacked MappingRecord for a valid MappingID (> 0).
func (t *FrameTable) Mapping(id MappingID) MappingRecord {
	return t.mappings.get(uint32(id))
}

// String returns the immutable symbol or file name for a published StringID,
// or "" when id == 0. Lock-free and safe for concurrent readers.
func (t *FrameTable) String(id StringID) string {
	if id == 0 {
		return ""
	}
	return t.strings.get(uint32(id))
}

// Frame reconstructs a libpf.Frame value for id (used by coredump and tests).
func (t *FrameTable) Frame(id FrameID) Frame {
	rec := t.Record(id)
	out := Frame{
		FunctionName:    String{value: t.String(rec.FuncNameID)},
		SourceFile:      String{value: t.String(rec.SourceFileID)},
		SourceLine:      rec.SourceLine,
		SourceColumn:    rec.SourceColumn,
		AddressOrLineno: rec.AddressOrLineno,
		FunctionOffset:  rec.FunctionOffset,
		Type:            rec.Type,
	}
	if rec.MappingID != 0 {
		out.Mapping = t.reconstructMapping(rec.MappingID)
	}
	return out
}

func (t *FrameTable) reconstructMapping(id MappingID) FrameMapping {
	mr := t.mappings.ptr(uint32(id))
	var file FrameMappingFile
	if mr.HasFile {
		file = NewFrameMappingFile(FrameMappingFileData{
			FileID:     mr.FileID,
			FileName:   String{value: t.String(mr.FileNameID)},
			GnuBuildID: t.String(mr.GnuBuildID),
			GoBuildID:  t.String(mr.GoBuildID),
		})
	}
	return NewFrameMapping(FrameMappingData{
		File:       file,
		Start:      mr.Start,
		End:        mr.End,
		FileOffset: mr.FileOffset,
	})
}

// Append interns frame into the table and returns its dense FrameID.
// Safe to call concurrently with readers and other writers.
func (t *FrameTable) Append(frame *Frame) FrameID {
	t.mu.Lock()
	defer t.mu.Unlock()

	var mappingID MappingID
	var fileID FileID
	if frame.Mapping.Valid() {
		mappingID, fileID = t.internMappingLocked(frame.Mapping)
	}
	rec := FrameRecord{
		AddressOrLineno: frame.AddressOrLineno,
		SourceLine:      frame.SourceLine,
		SourceColumn:    frame.SourceColumn,
		FunctionOffset:  frame.FunctionOffset,
		MappingID:       mappingID,
		FuncNameID:      t.internStringLocked(frame.FunctionName.String()),
		SourceFileID:    t.internStringLocked(frame.SourceFile.String()),
		Type:            frame.Type,
	}
	contentHash := frameContentHash(&rec, fileID, frame.FunctionName, frame.SourceFile)
	if existing := t.lookupFrameLocked(rec, contentHash); existing != InvalidFrameID {
		return existing
	}

	// Publish hashes before records so Len() reflects both chunks.
	t.hashes.push(contentHash)
	newID := FrameID(t.records.push(rec))
	t.putFrameIndexLocked(newID, contentHash)
	return newID
}

func (t *FrameTable) internStringLocked(str string) StringID {
	if str == "" {
		return 0
	}
	if id, ok := t.stringToID[str]; ok {
		return id
	}
	id := StringID(t.strings.push(str))
	if t.stringToID == nil {
		t.stringToID = make(map[string]StringID, frameIndexMinCap)
	}
	t.stringToID[str] = id
	return id
}

func (t *FrameTable) internMappingLocked(fm FrameMapping) (MappingID, FileID) {
	if id, ok := t.mappingByHandle[fm]; ok {
		return id, t.mappings.ptr(uint32(id)).FileID
	}
	md := fm.Value()
	var mf FrameMappingFileData
	hasFile := md.File != (FrameMappingFile{})
	if hasFile {
		mf = md.File.Value()
	}
	id := MappingID(t.mappings.push(MappingRecord{
		FileID:     mf.FileID,
		Start:      md.Start,
		End:        md.End,
		FileOffset: md.FileOffset,
		FileNameID: t.internStringLocked(mf.FileName.String()),
		GnuBuildID: t.internStringLocked(mf.GnuBuildID),
		GoBuildID:  t.internStringLocked(mf.GoBuildID),
		HasFile:    hasFile,
	}))
	if t.mappingByHandle == nil {
		t.mappingByHandle = make(map[FrameMapping]MappingID, initialMappingCap)
	}
	t.mappingByHandle[fm] = id
	return id, mf.FileID
}

func (t *FrameTable) lookupFrameLocked(rec FrameRecord, contentHash uint64) FrameID {
	if len(t.frameIndex) == 0 {
		return InvalidFrameID
	}
	mask := uint32(len(t.frameIndex) - 1)
	for slot := uint32(contentHash) & mask; ; slot = (slot + 1) & mask {
		id := FrameID(t.frameIndex[slot])
		if id == InvalidFrameID {
			return InvalidFrameID
		}
		if t.hashes.get(uint32(id)) == contentHash && *t.records.ptr(uint32(id)) == rec {
			return id
		}
	}
}

func (t *FrameTable) putFrameIndexLocked(id FrameID, contentHash uint64) {
	if int(id)*frameIndexLoadScale > len(t.frameIndex) {
		newCap := max(len(t.frameIndex)*frameIndexLoadScale, frameIndexMinCap)
		next := make([]uint32, newCap)
		for existing := FrameID(1); existing <= id; existing++ {
			insertFrameSlot(next, existing, t.hashes.get(uint32(existing)))
		}
		t.frameIndex = next
		return
	}
	insertFrameSlot(t.frameIndex, id, contentHash)
}

func insertFrameSlot(slots []uint32, id FrameID, contentHash uint64) {
	mask := uint32(len(slots) - 1)
	for slot := uint32(contentHash) & mask; ; slot = (slot + 1) & mask {
		if slots[slot] == 0 {
			slots[slot] = uint32(id)
			return
		}
	}
}

// frameContentHash computes a deterministic 64-bit hash of a frame's logical
// content so Trace.Hash survives epoch rotations. Length prefixes keep string
// boundaries unambiguous even when names contain NUL bytes.
func frameContentHash(rec *FrameRecord, fileID FileID, funcName, sourceFile String) uint64 {
	var buf [frameHashStackBytes]byte
	fnStr, sfStr := funcName.String(), sourceFile.String()
	hdr := appendFrameHashHeader(buf[:0], rec, fileID, [2]uint32{uint32(len(fnStr)), uint32(len(sfStr))})

	if len(hdr)+len(fnStr)+len(sfStr) <= len(buf) {
		pos := len(hdr)
		pos += copy(buf[pos:], fnStr)
		pos += copy(buf[pos:], sfStr)
		return xxh3.Hash(buf[:pos])
	}
	return hashFrameContentLong(hdr, funcName, sourceFile)
}

func appendFrameHashHeader(dst []byte, rec *FrameRecord, fileID FileID, strLens [2]uint32) []byte {
	dst = binary.LittleEndian.AppendUint64(dst, fileID.Hi())
	dst = binary.LittleEndian.AppendUint64(dst, fileID.Lo())
	dst = binary.LittleEndian.AppendUint64(dst, uint64(rec.AddressOrLineno))
	dst = binary.LittleEndian.AppendUint64(dst, uint64(rec.SourceLine))
	dst = binary.LittleEndian.AppendUint64(dst, uint64(rec.SourceColumn))
	dst = binary.LittleEndian.AppendUint32(dst, rec.FunctionOffset)
	dst = append(dst, byte(rec.Type))
	dst = binary.LittleEndian.AppendUint32(dst, strLens[0])
	return binary.LittleEndian.AppendUint32(dst, strLens[1])
}

func hashFrameContentLong(hdr []byte, funcName, sourceFile String) uint64 {
	hasher := xxh3.New()
	_, _ = hasher.Write(hdr)
	_, _ = hasher.WriteString(funcName.String())
	_, _ = hasher.WriteString(sourceFile.String())
	return hasher.Sum64()
}
