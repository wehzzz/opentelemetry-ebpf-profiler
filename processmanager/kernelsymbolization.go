// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"go.opentelemetry.io/ebpf-profiler/kallsyms"
	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func (pm *ProcessManager) appendKernelFrames(addrs []uint64, dst *libpf.Frames) (uint64, uint64) {
	var cacheHit, cacheMiss uint64
	snapshot := pm.kernelSymbols.Snapshot()
	for _, addr := range addrs {
		hit, miss := pm.appendKernelFrame(snapshot, libpf.Address(addr), dst)
		cacheHit += hit
		cacheMiss += miss
	}
	return cacheHit, cacheMiss
}

func (pm *ProcessManager) appendKernelFrame(
	snapshot kallsyms.Snapshot,
	address libpf.Address,
	dst *libpf.Frames,
) (uint64, uint64) {
	// Kernel/module symbols are the common case. BPF JIT addresses do not
	// overlap module ranges, so cache probe order preserves ResolveAddress precedence.
	kKey := kernelFrameCacheKey(address, snapshot.KernelGeneration())
	if pm.frameCache.AppendTo(&kKey, dst) {
		return 1, 0
	}
	bKey := kernelFrameCacheKey(address, snapshot.BPFGeneration())
	if pm.frameCache.AppendTo(&bKey, dst) {
		return 1, 0
	}

	oldLen := dst.Len()
	resolution, resolved := snapshot.ResolveAddress(address)
	if appendSymbolizedKernelFrame(address, resolution, dst) && resolved {
		rKey := kernelFrameCacheKey(address, resolution.Generation)
		pm.frameCache.Add(&rKey, dst.IDs()[oldLen:])
		return 0, 1
	}
	return 0, 0
}

func appendSymbolizedKernelFrame(
	address libpf.Address,
	resolution kallsyms.AddressResolution,
	dst *libpf.Frames,
) bool {
	if resolution.Source == kallsyms.SymbolSourceBPF {
		dst.Append(&libpf.Frame{
			Type:            libpf.KernelFrame,
			AddressOrLineno: libpf.AddressOrLineno(resolution.BPFOffset),
			FunctionName:    libpf.StringFromOwned(resolution.BPFName),
		})
		return true
	}

	frame := libpf.Frame{
		Type:            libpf.KernelFrame,
		AddressOrLineno: libpf.AddressOrLineno(address - 1),
	}
	cacheable := false

	if kmod := resolution.Module; kmod != nil {
		frame.Mapping = kmod.Mapping()
		cacheable = frame.Mapping.Valid()
		frame.AddressOrLineno -= libpf.AddressOrLineno(kmod.Start())
		if name, _, err := kmod.LookupSymbolByAddress(address); err == nil {
			frame.FunctionName = libpf.StringFromOwned(name)
		}
	}

	dst.Append(&frame)
	return cacheable
}
