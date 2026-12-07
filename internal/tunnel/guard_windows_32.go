//go:build windows && (386 || arm)

package tunnel

import "golang.org/x/sys/windows"

// fwpmFilter0 is FWPM_FILTER0 with the padding of 32-bit Windows, where
// 64-bit members are 8-byte aligned (Go aligns them to 4).
type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	_                   [4]byte
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	_                   [4]byte
	filterID            uint64
	effectiveWeight     fwpValue0
}
