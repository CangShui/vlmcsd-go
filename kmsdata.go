package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
)

// On-disk layout of the vlmcsd.kmd file (version 2.x). All structs are 32 bytes
// and stored little-endian. The header is followed by CsvlkData[CsvlkCount],
// then the App/Kms/Sku item lists, the HostBuild list, and C-string data.

const (
	kmsOptionsUseNDR64 = 1 << 0

	hostBuildFlagUseNdr64   = 1 << 0
	hostBuildFlagUseForEpid = 1 << 1
	hostBuildFlagMayBeServer = 1 << 2
)

type csvlkData struct {
	EPid             string // resolved from EPidOffset
	EPidIniName      string // string following EPid
	EPidFullName     string // string following EPidIniName
	ReleaseDate      int64
	GroupID          uint32
	MinKeyID         uint32
	MaxKeyID         uint32
	MinActiveClients uint8
}

type vlmcsdData struct {
	GUID            [16]byte
	Name            string
	AppIndex        uint8
	KmsIndex        uint8
	ProtocolVersion uint8
	NCountPolicy    uint8
	IsRetail        uint8
	IsPreview       uint8
	EPidIndex       uint8
}

type hostBuild struct {
	DisplayName string
	ReleaseDate int64
	BuildNumber int32
	PlatformID  int32
	Flags       uint32
}

type kmsData struct {
	raw          []byte
	MajorVersion uint16
	MinorVersion uint16
	CsvlkCount   uint8
	Flags        uint8
	AppItemCount int32
	KmsItemCount int32
	SkuItemCount int32
	HostBuildCount int32
	CsvlkData    []csvlkData
	AppItems     []vlmcsdData
	KmsItems     []vlmcsdData
	SkuItems     []vlmcsdData
	HostBuilds   []hostBuild
}

// loadKmsDataBytes locates and reads the vlmcsd.kmd file: the path given via -j,
// otherwise vlmcsd.kmd next to the executable, otherwise the embedded copy.
func loadKmsDataBytes(explicitPath string) ([]byte, error) {
	if explicitPath != "" {
		return os.ReadFile(explicitPath)
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "vlmcsd.kmd")
		if b, err := os.ReadFile(p); err == nil {
			return b, nil
		}
	}
	return embeddedKmsData, nil
}

func parseKmsData(raw []byte) (*kmsData, error) {
	if len(raw) < 72 {
		return nil, fmt.Errorf("kms data file too small")
	}
	if string(raw[:3]) != "KMD" {
		return nil, fmt.Errorf("not a KMS data file (bad magic)")
	}
	d := &kmsData{raw: raw}
	// VERSION_INFO is a DWORD union { DWORD Version; struct { WORD MinorVer; WORD MajorVer; } }.
	// On little-endian the low WORD (offset 4) is MinorVer, the high WORD (offset 6) is MajorVer.
	d.MinorVersion = binary.LittleEndian.Uint16(raw[4:])
	d.MajorVersion = binary.LittleEndian.Uint16(raw[6:])
	if d.MajorVersion != 2 {
		return nil, fmt.Errorf("unsupported KMS data version %d", d.MajorVersion)
	}
	d.CsvlkCount = raw[8]
	d.Flags = raw[9]
	d.AppItemCount = int32(binary.LittleEndian.Uint32(raw[12:]))
	d.KmsItemCount = int32(binary.LittleEndian.Uint32(raw[16:]))
	d.SkuItemCount = int32(binary.LittleEndian.Uint32(raw[20:]))
	d.HostBuildCount = int32(binary.LittleEndian.Uint32(raw[24:]))

	// Data pointers (5 * uint64) start at offset 32.
	dataPtr := func(idx int) int {
		off := 32 + idx*8
		return int(binary.LittleEndian.Uint64(raw[off:]))
	}
	appOff := dataPtr(0)
	kmsOff := dataPtr(1)
	skuOff := dataPtr(2)
	hostOff := dataPtr(3)

	// CsvlkData starts right after the 5 data pointers (offset 72).
	d.CsvlkData = make([]csvlkData, d.CsvlkCount)
	for i := 0; i < int(d.CsvlkCount); i++ {
		base := 72 + i*32
		epidOff := int(binary.LittleEndian.Uint64(raw[base:]))
		d.CsvlkData[i].ReleaseDate = int64(binary.LittleEndian.Uint64(raw[base+8:]))
		d.CsvlkData[i].GroupID = binary.LittleEndian.Uint32(raw[base+16:])
		d.CsvlkData[i].MinKeyID = binary.LittleEndian.Uint32(raw[base+20:])
		d.CsvlkData[i].MaxKeyID = binary.LittleEndian.Uint32(raw[base+24:])
		d.CsvlkData[i].MinActiveClients = raw[base+28]
		d.CsvlkData[i].EPid = cstr(raw, epidOff)
		// EPid is followed by the ini name and then the full display name.
		d.CsvlkData[i].EPidIniName = nextCstr(raw, epidOff)
		d.CsvlkData[i].EPidFullName = nextCstr(raw, epidOff+len(d.CsvlkData[i].EPidIniName)+1)
	}

	totalItems := int(d.AppItemCount + d.KmsItemCount + d.SkuItemCount)
	items := make([]vlmcsdData, totalItems)
	for i := 0; i < totalItems; i++ {
		// AppItems start at appOff, KmsItems at kmsOff, SkuItems at skuOff.
		var base int
		switch {
		case i < int(d.AppItemCount):
			base = appOff + i*32
		case i < int(d.AppItemCount+d.KmsItemCount):
			base = kmsOff + (i-int(d.AppItemCount))*32
		default:
			base = skuOff + (i-int(d.AppItemCount+d.KmsItemCount))*32
		}
		copy(items[i].GUID[:], raw[base:base+16])
		nameOff := int(binary.LittleEndian.Uint64(raw[base+16:]))
		items[i].Name = cstr(raw, nameOff)
		items[i].AppIndex = raw[base+24]
		items[i].KmsIndex = raw[base+25]
		items[i].ProtocolVersion = raw[base+26]
		items[i].NCountPolicy = raw[base+27]
		items[i].IsRetail = raw[base+28]
		items[i].IsPreview = raw[base+29]
		items[i].EPidIndex = raw[base+30]
	}
	d.AppItems = items[:d.AppItemCount]
	d.KmsItems = items[d.AppItemCount : int(d.AppItemCount)+int(d.KmsItemCount)]
	d.SkuItems = items[int(d.AppItemCount)+int(d.KmsItemCount):]

	d.HostBuilds = make([]hostBuild, d.HostBuildCount)
	for i := 0; i < int(d.HostBuildCount); i++ {
		base := hostOff + i*32
		nameOff := int(binary.LittleEndian.Uint64(raw[base:]))
		d.HostBuilds[i].ReleaseDate = int64(binary.LittleEndian.Uint64(raw[base+8:]))
		d.HostBuilds[i].BuildNumber = int32(binary.LittleEndian.Uint32(raw[base+16:]))
		d.HostBuilds[i].PlatformID = int32(binary.LittleEndian.Uint32(raw[base+20:]))
		d.HostBuilds[i].Flags = binary.LittleEndian.Uint32(raw[base+24:])
		d.HostBuilds[i].DisplayName = cstr(raw, nameOff)
	}

	return d, nil
}

// cstr reads a NUL-terminated C string starting at off.
func cstr(raw []byte, off int) string {
	if off <= 0 || off >= len(raw) {
		return ""
	}
	end := off
	for end < len(raw) && raw[end] != 0 {
		end++
	}
	return string(raw[off:end])
}

// nextCstr returns the C string that follows the string starting at off.
func nextCstr(raw []byte, off int) string {
	if off <= 0 || off >= len(raw) {
		return ""
	}
	end := off
	for end < len(raw) && raw[end] != 0 {
		end++
	}
	return cstr(raw, end+1)
}

// getProductIndex mirrors vlmcsd getProductIndex: scan the list backwards, return
// the index of a matching GUID (or -1) and the associated ePID/name.
func (d *kmsData) getProductIndex(guid [16]byte, list []vlmcsdData) (int, string, string) {
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].GUID == guid {
			epid := ""
			if int(list[i].EPidIndex) < len(d.CsvlkData) {
				epid = d.CsvlkData[list[i].EPidIndex].EPid
			}
			return i, list[i].Name, epid
		}
	}
	return -1, "Unknown", d.CsvlkData[0].EPid
}
