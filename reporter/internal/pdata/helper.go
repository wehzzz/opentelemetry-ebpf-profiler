package pdata // import "go.opentelemetry.io/ebpf-profiler/reporter/internal/pdata"

import (
	"slices"
	"strconv"
	"time"

	"github.com/zeebo/xxh3"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/reporter/internal/orderedset"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

// locationInfo is a helper used to deduplicate Locations.
type locationInfo struct {
	address       uint64
	mappingIndex  int32
	frameType     libpf.FrameType
	hasLine       bool
	lineNumber    int64
	columnNumber  int64
	functionIndex int32
}

// funcInfo is a helper used to deduplicate Functions.
type funcInfo struct {
	nameIdx     int32
	fileNameIdx int32
}

// mappingKey deduplicates OTLP MappingTable entries across FrameTables without
// touching unique.Handle.
type mappingKey struct {
	fileID     libpf.FileID
	start      libpf.Address
	end        libpf.Address
	fileOffset uint64
	fileName   string
	gnuBuildID string
	goBuildID  string
	valid      bool
}

// stackInfo is a helper used to deduplicate Stacks.
type stackInfo struct {
	locationIndicesHash uint64
}

// hashLocationIndices computes a hash for a slice of location indices.
func hashLocationIndices(locationIndices []int32) uint64 {
	return xxh3.Hash(pfunsafe.FromSlice(locationIndices))
}

// linkInfo is a helper used to deduplicate Links.
type linkInfo struct {
	spanID  libpf.SpanID
	traceID libpf.TraceID
}

// frameTableCache stores O(1) direct-indexed OTLP dictionary translations for
// a single FrameTable during one Pdata.Generate call. Entries store idx+1 so 0
// unambiguously marks an uncached slot.
type frameTableCache struct {
	table         *libpf.FrameTable
	frameToLoc    []int32
	mappingToOTLP []int32
	strToOTLP     []int32
}

type dictionaryHints struct {
	sampleCount int
	firstTable  *libpf.FrameTable
}

type generateMeta struct {
	agentName       string
	agentVersion    string
	collectionStart time.Time
	collectionEnd   time.Time
}

type dictionarySets struct {
	strings   orderedset.OrderedSet[string]
	funcs     orderedset.OrderedSet[funcInfo]
	mappings  orderedset.OrderedSet[mappingKey]
	stacks    orderedset.OrderedSet[stackInfo]
	locations orderedset.OrderedSet[locationInfo]
	links     orderedset.OrderedSet[linkInfo]
}

type tableCacheMap struct {
	lastTable *libpf.FrameTable
	lastCache *frameTableCache
	byTable   map[*libpf.FrameTable]*frameTableCache
}

// dictionaryBuilder builds one OTLP ProfilesDictionary across all profiles in
// a Generate call, combining per-FrameTable O(1) array caches with cross-table
// deduplication sets so epoch rollovers and snapshots never emit duplicates.
type dictionaryBuilder struct {
	dic     pprofile.ProfilesDictionary
	attrMgr *samples.AttrTableManager
	meta    generateMeta
	sets    dictionarySets
	caches  tableCacheMap

	// Cached AttributeTable index (+1) per FrameType to avoid map[attrKey] lookups
	// on every new Location.
	frameTypeAttr [256]int32
}

const (
	defaultDictCap      = 64
	framesPerSampleHint = 4
	maxMappingCapHint   = 256
	initialTableCacheN  = 2
	errorCodeBase       = 10
)

type dictionaryCaps struct {
	stackCap int
	locCap   int
	strCap   int
	mapCap   int
}

func computeDictionaryCaps(hints dictionaryHints) dictionaryCaps {
	caps := dictionaryCaps{
		stackCap: max(hints.sampleCount+1, defaultDictCap),
		locCap:   defaultDictCap,
		strCap:   defaultDictCap,
		mapCap:   defaultDictCap,
	}
	if tbl := hints.firstTable; tbl != nil {
		caps.locCap = max(min(tbl.Len()+1, hints.sampleCount*framesPerSampleHint+1), defaultDictCap)
		caps.strCap = max(min(tbl.StringLen()+1, caps.locCap), defaultDictCap)
		caps.mapCap = max(min(tbl.MappingLen()+1, maxMappingCapHint), defaultDictCap)
	}
	return caps
}

func newDictionaryBuilder(
	dic pprofile.ProfilesDictionary,
	meta generateMeta,
	hints dictionaryHints,
) *dictionaryBuilder {
	caps := computeDictionaryCaps(hints)
	builder := &dictionaryBuilder{
		dic:  dic,
		meta: meta,
		sets: dictionarySets{
			strings:   make(orderedset.OrderedSet[string], caps.strCap),
			funcs:     make(orderedset.OrderedSet[funcInfo], caps.strCap),
			mappings:  make(orderedset.OrderedSet[mappingKey], caps.mapCap),
			stacks:    make(orderedset.OrderedSet[stackInfo], caps.stackCap),
			locations: make(orderedset.OrderedSet[locationInfo], caps.locCap),
			links:     make(orderedset.OrderedSet[linkInfo], defaultDictCap),
		},
	}
	builder.initEmptyEntries(caps)
	builder.attrMgr = samples.NewAttrTableManager(builder.sets.strings, dic.AttributeTable())
	return builder
}

func (d *dictionaryBuilder) initEmptyEntries(caps dictionaryCaps) {
	// By specification, the first element of every dictionary table is empty.
	d.sets.strings.Add("")
	d.sets.funcs.Add(funcInfo{})
	d.sets.mappings.Add(mappingKey{})
	d.sets.stacks.Add(stackInfo{})
	d.sets.locations.Add(locationInfo{})
	d.sets.links.Add(linkInfo{})

	d.dic.LinkTable().AppendEmpty()
	d.dic.MappingTable().EnsureCapacity(caps.mapCap)
	d.dic.MappingTable().AppendEmpty()
	d.dic.StackTable().EnsureCapacity(caps.stackCap)
	d.dic.StackTable().AppendEmpty()
	d.dic.AttributeTable().AppendEmpty()
	d.dic.LocationTable().EnsureCapacity(caps.locCap)
	d.dic.LocationTable().AppendEmpty()
}

func (d *dictionaryBuilder) tableCache(table *libpf.FrameTable) *frameTableCache {
	if table == d.caches.lastTable {
		return d.caches.lastCache
	}
	return d.tableCacheSlow(table)
}

func (d *dictionaryBuilder) tableCacheSlow(table *libpf.FrameTable) *frameTableCache {
	if d.caches.byTable == nil {
		d.caches.byTable = make(map[*libpf.FrameTable]*frameTableCache, initialTableCacheN)
	}
	tc, ok := d.caches.byTable[table]
	if !ok {
		tc = &frameTableCache{
			table:         table,
			frameToLoc:    make([]int32, table.Len()+1),
			mappingToOTLP: make([]int32, table.MappingLen()+1),
			strToOTLP:     make([]int32, table.StringLen()+1),
		}
		d.caches.byTable[table] = tc
	}
	d.caches.lastTable = table
	d.caches.lastCache = tc
	return tc
}

func (d *dictionaryBuilder) resolveLocations(frames libpf.Frames, dst []int32) []int32 {
	ids := frames.IDs()
	if len(ids) == 0 {
		return dst[:0]
	}
	dst = slices.Grow(dst[:0], len(ids))[:len(ids)]
	tc := d.tableCache(frames.Table())
	frameToLoc := tc.frameToLoc
	for i, id := range ids {
		if int(id) < len(frameToLoc) {
			if cached := frameToLoc[id]; cached != 0 {
				dst[i] = cached - 1
				continue
			}
		}
		dst[i] = d.resolveFrameMiss(tc, id)
	}
	return dst
}

func (d *dictionaryBuilder) resolveFrameMiss(tc *frameTableCache, id libpf.FrameID) int32 {
	rec := tc.table.Record(id)
	locInfo := locationInfo{
		address:      uint64(rec.AddressOrLineno),
		mappingIndex: d.resolveMapping(tc, rec.MappingID),
		frameType:    rec.Type,
	}
	if rec.FuncNameID != 0 || rec.SourceFileID != 0 {
		locInfo.hasLine = true
		locInfo.lineNumber = int64(rec.SourceLine)
		locInfo.columnNumber = int64(rec.SourceColumn)
		locInfo.functionIndex = d.sets.funcs.Add(funcInfo{
			nameIdx:     d.resolveString(tc, rec.FuncNameID),
			fileNameIdx: d.resolveString(tc, rec.SourceFileID),
		})
	}
	idx, exists := d.sets.locations.AddWithCheck(locInfo)
	if !exists {
		d.appendLocation(locInfo)
	}
	if int(id) < len(tc.frameToLoc) {
		tc.frameToLoc[id] = idx + 1
	}
	return idx
}

func (d *dictionaryBuilder) appendLocation(locInfo locationInfo) {
	loc := d.dic.LocationTable().AppendEmpty()
	if !locInfo.frameType.IsError() {
		loc.SetAddress(locInfo.address)
	}
	loc.SetMappingIndex(locInfo.mappingIndex)
	if locInfo.hasLine {
		line := loc.Lines().AppendEmpty()
		line.SetLine(locInfo.lineNumber)
		line.SetColumn(locInfo.columnNumber)
		line.SetFunctionIndex(locInfo.functionIndex)
	}
	attrs := loc.AttributeIndices()
	d.appendFrameTypeAttr(attrs, locInfo.frameType)
	if locInfo.frameType.IsError() {
		d.attrMgr.AppendOptionalString(attrs,
			semconv.ErrorTypeKey, strconv.FormatUint(locInfo.address, errorCodeBase))
	}
}

func (d *dictionaryBuilder) appendFrameTypeAttr(attrs pcommon.Int32Slice, frameType libpf.FrameType) {
	if cached := d.frameTypeAttr[frameType]; cached != 0 {
		attrs.Append(cached - 1)
		return
	}
	before := attrs.Len()
	d.attrMgr.AppendOptionalString(attrs, semconv.ProfileFrameTypeKey, frameType.String())
	if attrs.Len() > before {
		d.frameTypeAttr[frameType] = attrs.At(before) + 1
	}
}

func (d *dictionaryBuilder) resolveMapping(tc *frameTableCache, id libpf.MappingID) int32 {
	if id == 0 {
		return 0
	}
	if int(id) < len(tc.mappingToOTLP) {
		if v := tc.mappingToOTLP[id]; v != 0 {
			return v - 1
		}
	}
	mr := tc.table.Mapping(id)
	mk := mappingKey{
		fileID:     mr.FileID,
		start:      mr.Start,
		end:        mr.End,
		fileOffset: mr.FileOffset,
		fileName:   tc.table.String(mr.FileNameID),
		gnuBuildID: tc.table.String(mr.GnuBuildID),
		goBuildID:  tc.table.String(mr.GoBuildID),
		valid:      true,
	}
	idx, exists := d.sets.mappings.AddWithCheck(mk)
	if !exists {
		d.appendMapping(mk)
	}
	if int(id) < len(tc.mappingToOTLP) {
		tc.mappingToOTLP[id] = idx + 1
	}
	return idx
}

func (d *dictionaryBuilder) appendMapping(mk mappingKey) {
	mapping := d.dic.MappingTable().AppendEmpty()
	mapping.SetMemoryStart(uint64(mk.start))
	mapping.SetMemoryLimit(uint64(mk.end))
	mapping.SetFileOffset(mk.fileOffset)
	mapping.SetFilenameStrindex(d.sets.strings.Add(mk.fileName))

	d.attrMgr.AppendOptionalString(mapping.AttributeIndices(),
		semconv.ProcessExecutableBuildIDGNUKey, mk.gnuBuildID)
	d.attrMgr.AppendOptionalString(mapping.AttributeIndices(),
		semconv.ProcessExecutableBuildIDGoKey, mk.goBuildID)
	d.attrMgr.AppendOptionalString(mapping.AttributeIndices(),
		semconv.ProcessExecutableBuildIDHtlhashKey, mk.fileID.StringNoQuotes())
}

func (d *dictionaryBuilder) resolveString(tc *frameTableCache, id libpf.StringID) int32 {
	if id == 0 {
		return 0
	}
	if int(id) < len(tc.strToOTLP) {
		if v := tc.strToOTLP[id]; v != 0 {
			return v - 1
		}
	}
	idx := d.sets.strings.Add(tc.table.String(id))
	if int(id) < len(tc.strToOTLP) {
		tc.strToOTLP[id] = idx + 1
	}
	return idx
}

func (d *dictionaryBuilder) resolveLink(traceID libpf.TraceID, spanID libpf.SpanID) int32 {
	link, exists := d.sets.links.AddWithCheck(linkInfo{
		traceID: traceID,
		spanID:  spanID,
	})
	if !exists {
		l := d.dic.LinkTable().AppendEmpty()
		l.SetSpanID(pcommon.SpanID(spanID))
		l.SetTraceID(pcommon.TraceID(traceID))
	}
	return link
}

func (d *dictionaryBuilder) resolveStack(locationIndices []int32) int32 {
	stackIdx, exists := d.sets.stacks.AddWithCheck(stackInfo{
		locationIndicesHash: hashLocationIndices(locationIndices),
	})
	if !exists {
		stack := d.dic.StackTable().AppendEmpty()
		stack.LocationIndices().Append(locationIndices...)
	}
	return stackIdx
}

func (d *dictionaryBuilder) finalize() {
	funcTable := d.dic.FunctionTable()
	funcTable.EnsureCapacity(len(d.sets.funcs))
	for range d.sets.funcs {
		funcTable.AppendEmpty()
	}
	for v, idx := range d.sets.funcs {
		f := funcTable.At(int(idx))
		f.SetNameStrindex(v.nameIdx)
		f.SetFilenameStrindex(v.fileNameIdx)
	}

	stringTable := d.dic.StringTable()
	stringTable.EnsureCapacity(len(d.sets.strings))
	for _, val := range d.sets.strings.ToSlice() {
		stringTable.Append(val)
	}
}
