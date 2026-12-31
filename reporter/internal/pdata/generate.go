// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pdata // import "go.opentelemetry.io/ebpf-profiler/reporter/internal/pdata"

import (
	"iter"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

const (
	ExecutableCacheLifetime = 1 * time.Hour
	threadContextAttrCount  = 3
)

// Generate generates a pdata request out of internal profiles data, to be
// exported. The collectionStartTime and collectionEndTime define the time window
// during which the profiler was actively collecting samples.
func (p *Pdata) Generate(tree samples.TraceEventsTree,
	agentName, agentVersion string,
	collectionStartTime, collectionEndTime time.Time,
) (pprofile.Profiles, error) {
	profiles := pprofile.NewProfiles()
	adjustedStart, hints := scanTreeHints(tree, collectionStartTime)
	builder := newDictionaryBuilder(profiles.Dictionary(), generateMeta{
		agentName:       agentName,
		agentVersion:    agentVersion,
		collectionStart: adjustedStart,
		collectionEnd:   collectionEndTime,
	}, hints)

	for resource, toEvents := range tree {
		if len(toEvents.Events) == 0 && len(toEvents.Snapshots) == 0 {
			continue
		}
		if err := p.appendResourceProfiles(profiles, builder, resource, toEvents); err != nil {
			return profiles, err
		}
	}

	builder.finalize()
	return profiles, nil
}

func scanTreeHints(tree samples.TraceEventsTree, start time.Time) (time.Time, dictionaryHints) {
	adjusted := start
	var hints dictionaryHints
	for _, resourceToEvents := range tree {
		adjusted = scanEventMap(resourceToEvents.Events, adjusted, &hints)
		scanSnapshotMap(resourceToEvents.Snapshots, &hints)
	}
	if adjusted.Before(start) {
		log.Debugf("Adjusted profile start time backward by %v to include oldest sample",
			start.Sub(adjusted))
	}
	return adjusted, hints
}

func scanEventMap(
	eventsByType map[*samples.TypeMetadata]samples.SampleToEvents,
	cur time.Time,
	hints *dictionaryHints,
) time.Time {
	for _, traceEvents := range eventsByType {
		hints.sampleCount += len(traceEvents)
		for _, traceInfo := range traceEvents {
			if hints.firstTable == nil {
				hints.firstTable = traceInfo.Frames.Table()
			}
			cur = minSampleTime(traceInfo.Timestamps, cur)
		}
	}
	return cur
}

func minSampleTime(timestamps []uint64, cur time.Time) time.Time {
	for _, ts := range timestamps {
		if sampleTime := time.Unix(0, int64(ts)); sampleTime.Before(cur) {
			cur = sampleTime
		}
	}
	return cur
}

func scanSnapshotMap(
	snapshotsByType map[*samples.TypeMetadata]samples.SampleToEvents,
	hints *dictionaryHints,
) {
	for _, traceEvents := range snapshotsByType {
		hints.sampleCount += len(traceEvents)
		if hints.firstTable != nil {
			continue
		}
		for _, traceInfo := range traceEvents {
			if tbl := traceInfo.Frames.Table(); tbl != nil {
				hints.firstTable = tbl
				break
			}
		}
	}
}

func (p *Pdata) appendResourceProfiles(
	profiles pprofile.Profiles,
	builder *dictionaryBuilder,
	resource samples.ResourceKey,
	toEvents samples.ResourceToProfiles,
) error {
	meta := builder.meta
	rp := profiles.ResourceProfiles().AppendEmpty()
	setResourceAttributes(rp.Resource().Attributes(), resource, toEvents.EnvVars,
		toEvents.ResourceAttrs, meta.agentName, meta.agentVersion)
	rp.SetSchemaUrl(semconv.SchemaURL)

	sp := rp.ScopeProfiles().AppendEmpty()
	sp.Scope().SetName(meta.agentName)
	sp.Scope().SetVersion(meta.agentVersion)
	sp.SetSchemaUrl(semconv.SchemaURL)

	for profileType, events := range toEvents.Events {
		if err := p.appendProfiles(builder, sp, profileType, profileType.ReportValues,
			events, meta.collectionStart, meta.collectionEnd); err != nil {
			return err
		}
	}
	// Snapshots describe the state at the collection end. A zero duration
	// marks their profiles as instant. Their samples have no timestamps, so
	// they always carry values.
	for profileType, events := range toEvents.Snapshots {
		if err := p.appendProfiles(builder, sp, profileType, true,
			events, meta.collectionEnd, meta.collectionEnd); err != nil {
			return err
		}
	}
	return nil
}

// appendProfiles adds one profile per sample type of profileType to
// scopeProfiles.
func (p *Pdata) appendProfiles(
	builder *dictionaryBuilder,
	scopeProfiles pprofile.ScopeProfiles,
	profileType *samples.TypeMetadata,
	reportValues bool,
	events samples.SampleToEvents,
	profileStart, profileEnd time.Time,
) error {
	if len(events) == 0 || len(profileType.SampleTypes) == 0 {
		// Do not append empty profiles.
		return nil
	}

	// Every emitted profile shares the same event and sample structure.
	// With more than one sample type, materialize one key order so cloned
	// samples stay aligned while each profile selects its column from the
	// flat event-major Values array. A single profile can iterate directly.
	valueWidth := len(profileType.SampleTypes)
	var keys []samples.SampleKey
	order := maps.Keys(events)
	if valueWidth > 1 {
		keys = slices.Collect(order)
		order = slices.Values(keys)
	}

	prof := scopeProfiles.Profiles().AppendEmpty()
	if err := p.setProfile(builder,
		profileType, reportValues, profileType.SampleTypes[0], 0, valueWidth,
		events, order, prof, profileStart, profileEnd); err != nil {
		return err
	}

	// CopyTo deep-copies the sample into the additional profile because pdata
	// samples cannot be shared between profiles. This reuses the resolved stack,
	// links, timestamps, and attributes without repeating frame processing. The
	// copied value slice's capacity is reused below for the selected value column.
	for i := 1; i < valueWidth; i++ {
		sampleType := profileType.SampleTypes[i]
		dp := scopeProfiles.Profiles().AppendEmpty()
		p.initProfileMeta(builder, dp, sampleType, profileStart, profileEnd)
		src := prof.Samples()
		for j, k := range keys {
			s := dp.Samples().AppendEmpty()
			src.At(j).CopyTo(s)
			if reportValues {
				setSampleValues(s, events[k].Values, i, valueWidth)
			}
		}
	}
	return nil
}

// initProfileMeta sets a profile's metadata: the period and sample type from
// sampleType, and the collection window.
func (p *Pdata) initProfileMeta(
	builder *dictionaryBuilder,
	profile pprofile.Profile,
	sampleType samples.SampleType,
	collectionStartTime, collectionEndTime time.Time,
) {
	if period := sampleType.Period; period != nil {
		profile.SetPeriod(period.Value)
		pt := profile.PeriodType()
		pt.SetTypeStrindex(builder.sets.strings.Add(period.Type))
		pt.SetUnitStrindex(builder.sets.strings.Add(period.Unit))
	}
	st := profile.SampleType()
	st.SetTypeStrindex(builder.sets.strings.Add(sampleType.Type))
	st.SetUnitStrindex(builder.sets.strings.Add(sampleType.Unit))
	profile.SetDurationNano(uint64(collectionEndTime.Sub(collectionStartTime).Nanoseconds()))
	profile.SetTime(pcommon.Timestamp(collectionStartTime.UnixNano()))
}

// setProfile sets the data of an OTLP profile with all collected samples up to
// this moment.
func (p *Pdata) setProfile(
	builder *dictionaryBuilder,
	profileType *samples.TypeMetadata,
	reportValues bool,
	sampleType samples.SampleType,
	valueIndex, valueWidth int,
	events samples.SampleToEvents,
	// order is the iteration order over events; callers emitting more than one
	// profile pass a fixed order so their samples stay index-aligned.
	order iter.Seq[samples.SampleKey],
	profile pprofile.Profile,
	collectionStartTime, collectionEndTime time.Time,
) error {
	p.initProfileMeta(builder, profile, sampleType, collectionStartTime, collectionEndTime)

	// labelKeys avoids rebuilding the attribute key for every sample.
	enc := sampleAttrEncoder{
		attrMgr:     builder.attrMgr,
		extraProd:   p.ExtraSampleAttrProd,
		profileType: profileType,
		labelKeys:   make(map[libpf.String]attribute.Key),
	}
	var locationIndices []int32

	for sampleKey := range order {
		traceInfo := events[sampleKey]
		sample := profile.Samples().AppendEmpty()
		sample.TimestampsUnixNano().FromRaw(traceInfo.Timestamps)

		if reportValues {
			setSampleValues(sample, traceInfo.Values, valueIndex, valueWidth)
		}
		if sampleKey.SpanID != libpf.InvalidSpanID &&
			sampleKey.TraceID != libpf.InvalidTraceID {
			sample.SetLinkIndex(builder.resolveLink(sampleKey.TraceID, sampleKey.SpanID))
		}

		locationIndices = builder.resolveLocations(traceInfo.Frames, locationIndices[:0])
		sample.SetStackIndex(builder.resolveStack(locationIndices))
		enc.appendSampleAttributes(sampleKey, traceInfo, sample)
	}

	log.Debugf("Reporting OTLP profile with %d samples", profile.Samples().Len())
	return nil
}

type sampleAttrEncoder struct {
	attrMgr     *samples.AttrTableManager
	extraProd   samples.SampleAttrProducer
	profileType *samples.TypeMetadata
	labelKeys   map[libpf.String]attribute.Key
}

func (e *sampleAttrEncoder) appendSampleAttributes(
	sampleKey samples.SampleKey,
	traceInfo *samples.TraceEvents,
	sample pprofile.Sample,
) {
	attrs := sample.AttributeIndices()
	attrs.EnsureCapacity(len(traceInfo.Labels) + traceInfo.SampleAttrs.Len() + threadContextAttrCount)
	e.appendCustomLabels(attrs, traceInfo.Labels)

	for iter := traceInfo.SampleAttrs.Iter(); iter.Next(); {
		e.attrMgr.AppendAttribute(attrs, iter.Attribute())
	}
	if !e.profileType.OmitThreadContext {
		e.attrMgr.AppendOptionalString(attrs, semconv.ThreadNameKey, sampleKey.Comm.String())
		e.attrMgr.AppendInt(attrs, semconv.ThreadIDKey, sampleKey.TID)
		e.attrMgr.AppendInt(attrs, semconv.CPULogicalNumberKey, int64(sampleKey.CPU))
	}
	if e.extraProd != nil {
		attrs.Append(e.extraProd.ExtraSampleAttrs(e.attrMgr, sampleKey.ExtraMeta)...)
	}
}

func (e *sampleAttrEncoder) appendCustomLabels(attrs pcommon.Int32Slice, labels map[libpf.String]libpf.String) {
	for key, value := range labels {
		attrKey, ok := e.labelKeys[key]
		if !ok {
			// Once https://github.com/open-telemetry/semantic-conventions/issues/2561
			// reached an agreement, use the actual OTel SemConv attribute.
			attrKey = attribute.Key("process.context.label." + key.String())
			e.labelKeys[key] = attrKey
		}
		e.attrMgr.AppendOptionalString(attrs, attrKey, value.String())
	}
}

// setSampleValues replaces a sample's values with the value at index from
// each width-sized event group.
func setSampleValues(sample pprofile.Sample, values []int64, index, width int) {
	dst := sample.Values()
	if width == 1 {
		dst.FromRaw(values)
		return
	}
	dst.FromRaw(nil)
	for i := index; i < len(values); i += width {
		dst.Append(values[i])
	}
}

func setResourceAttributes(dst pcommon.Map, resourceKey samples.ResourceKey,
	envVars map[libpf.String]libpf.String, resourceAttrs attribute.Set,
	agentName, agentVersion string) {
	// container.id, process.pid, process.executable.{path,name},
	// telemetry.distro.{name,version}
	dst.EnsureCapacity(resourceAttrs.Len() + len(envVars) + 6)
	for iter := resourceAttrs.Iter(); iter.Next(); {
		kv := iter.Attribute()
		setAttributeValue(dst.PutEmpty(string(kv.Key)), kv.Value)
	}
	dst.PutStr(string(semconv.TelemetryDistroNameKey), agentName)
	dst.PutStr(string(semconv.TelemetryDistroVersionKey), agentVersion)
	if resourceKey.ContainerID != libpf.NullString {
		dst.PutStr(string(semconv.ContainerIDKey), resourceKey.ContainerID.String())
	}

	dst.PutInt(string(semconv.ProcessPIDKey), resourceKey.PID)

	if resourceKey.ExecutablePath != libpf.NullString {
		dst.PutStr(string(semconv.ProcessExecutablePathKey), resourceKey.ExecutablePath.String())
		_, exeName := filepath.Split(resourceKey.ExecutablePath.String())
		dst.PutStr(string(semconv.ProcessExecutableNameKey), exeName)
	}

	for key, value := range envVars {
		dst.PutStr("process.environment_variable."+key.String(), value.String())
	}
}

// setAttributeValue writes src into dst. dst is already inserted in its
// container, so a case that writes nothing yields an empty pcommon value.
func setAttributeValue(dst pcommon.Value, src attribute.Value) {
	switch src.Type() {
	case attribute.BOOL:
		dst.SetBool(src.AsBool())
	case attribute.INT64:
		dst.SetInt(src.AsInt64())
	case attribute.FLOAT64:
		dst.SetDouble(src.AsFloat64())
	case attribute.STRING:
		dst.SetStr(src.AsString())
	case attribute.BYTESLICE:
		dst.SetEmptyBytes().FromRaw(src.AsByteSlice())
	case attribute.BOOLSLICE:
		setSliceValue(dst, src.AsBoolSlice(), pcommon.Value.SetBool)
	case attribute.INT64SLICE:
		setSliceValue(dst, src.AsInt64Slice(), pcommon.Value.SetInt)
	case attribute.FLOAT64SLICE:
		setSliceValue(dst, src.AsFloat64Slice(), pcommon.Value.SetDouble)
	case attribute.STRINGSLICE:
		setSliceValue(dst, src.AsStringSlice(), pcommon.Value.SetStr)
	case attribute.SLICE:
		setSliceValue(dst, src.AsSlice(), setAttributeValue)
	case attribute.MAP:
		kvs := src.AsMap()
		m := dst.SetEmptyMap()
		m.EnsureCapacity(len(kvs))
		for _, kv := range kvs {
			setAttributeValue(m.PutEmpty(string(kv.Key)), kv.Value)
		}
	case attribute.EMPTY:
		// A published empty value, and dst already is one.
	default:
		// Reachable only if otel adds an attribute.Type.
		log.Warnf("setAttributeValue: no pcommon representation for %s, "+
			"emitting empty", src.Type())
	}
}

func setSliceValue[T any](dst pcommon.Value, values []T, set func(pcommon.Value, T)) {
	sl := dst.SetEmptySlice()
	sl.EnsureCapacity(len(values))
	for _, v := range values {
		set(sl.AppendEmpty(), v)
	}
}
