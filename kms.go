package main

import (
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand"
	"net"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// Wire-format sizes (packed, little-endian), mirroring kms.h macros. We use
// explicit byte offsets instead of Go structs because the on-wire layout is
// tightly packed and the PID is variable length.
const (
	requestBaseSize = 236
	pidBufferSize   = 64
	maxResponseSize = 384
	workstationBuf  = 64
	maxClients      = 671
)

const (
	offVersion         = 0
	offVMInfo          = 4
	offLicenseStatus   = 8
	offBindingExpiry   = 12
	offAppID           = 16
	offActID           = 32
	offKMSID           = 48
	offCMID            = 64
	offNPolicy         = 80
	offClientTime      = 84
	offCMIDPrev        = 92
	offWorkstationName = 108
)

const (
	respOffVersion      = 0
	respOffPIDSize      = 4
	respOffKmsPID       = 8
	respOffCMID         = 136
	respOffClientTime   = 152
	respOffCount        = 160
	respOffVLActivation = 164
	respOffVLRenewal    = 168
	respFixedSize       = 172
)

const (
	v4PreEpidSize  = 8
	v4PostEpidSize = 36
	v6DecryptSize  = 16 + requestBaseSize + 4
	v6Unencrypted  = 4 + 16
	v6PreEpidSize  = v6Unencrypted + 4 + 4
	v5PostEpidSize = v4PostEpidSize + 16 + 32
	v6PostEpidSize = v5PostEpidSize + 8 + 16 + 16
)

const (
	timeC1 = 0x00000022816889BD
	timeC2 = 0x000000208CBAB5ED
	timeC3 = 0x3156CD5AC628477A
)

var defaultHwId = [8]byte{0x3A, 0x1C, 0x04, 0x96, 0x00, 0xB6, 0x00, 0x76}

const (
	sOK            int32 = 0
	eInvalidData   int32 = -0x7F8FFF3 // 0x8007000D
	eDeclined      int32 = -0x3FB0FBE // 0xC004F042
	eClientTime    int32 = -0x3FB0F94 // 0xC004F06C
	eTooManyClient int32 = -0x3FB2EFC // 0xC004D104
)

var lcidList = []uint16{
	1078, 1052, 1025, 2049, 3073, 4097, 5121, 6145, 7169, 8193, 9217, 10241, 11265, 12289, 13313, 14337, 15361, 16385,
	1067, 1068, 2092, 1069, 1059, 1093, 5146, 1026, 1027, 1028, 2052, 3076, 4100, 5124, 1050, 4122, 1029, 1030, 1125, 1043, 2067,
	1033, 2057, 3081, 4105, 5129, 6153, 7177, 8201, 9225, 10249, 11273, 12297, 13321, 1061, 1080, 1065, 1035, 1036, 2060,
	3084, 4108, 5132, 6156, 1079, 1110, 1031, 2055, 3079, 4103, 5127, 1032, 1095, 1037, 1081, 1038, 1039, 1057, 1040, 2064, 1041, 1099,
	1087, 1111, 1042, 1088, 1062, 1063, 1071, 1086, 2110, 1100, 1082, 1153, 1102, 1104, 1044, 2068, 1045, 1046, 2070,
	1094, 1131, 2155, 3179, 1048, 1049, 9275, 4155, 5179, 3131, 1083, 2107, 8251, 6203, 7227, 1103, 2074, 6170, 3098,
	7194, 1051, 1060, 1034, 2058, 3082, 4106, 5130, 6154, 7178, 8202, 9226, 10250, 11274, 12298, 13322, 14346, 15370, 16394,
	17418, 18442, 19466, 20490, 1089, 1053, 2077, 1114, 1097, 1092, 1098, 1054, 1074, 1058, 1056, 1091, 2115, 1066, 1106, 1076, 1077,
}

var (
	vlActivationInterval  uint32 = 60 * 2
	vlRenewalInterval     uint32 = 60 * 24 * 7
	randomizationLevel    int    = 1
	lcidArg               uint16
	hostBuildArg          uint16
	whitelistingLevel     uint32
	checkClientTime       bool
	useServerRpcNDR64     = true
	useServerRpcBTFN      = true
	disconnectImmediately bool
	serverTimeout         uint32 = 30
)

type kmsResponseParam struct {
	Epid       string
	HwId       *[8]byte
	EpidSource string
	IsRandom   bool
}

var (
	kmsResponseParams []kmsResponseParam
	ndr64Defined      bool
)

var rngPool sync.Pool

func getRng() *mrand.Rand {
	if v := rngPool.Get(); v != nil {
		return v.(*mrand.Rand)
	}
	var seed [8]byte
	rand.Read(seed[:])
	s := int64(binary.LittleEndian.Uint64(seed[:]))
	return mrand.New(mrand.NewSource(s))
}

func putRng(r *mrand.Rand) { rngPool.Put(r) }

func rand32(r *mrand.Rand) uint32 { return uint32(r.Int31()) }

func get16RandomBytes(r *mrand.Rand, out []byte) {
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], rand32(r))
	}
}

func getUnixTimeAsFileTime() uint64 {
	return (uint64(time.Now().Unix()) + 11644473600) * 10000000
}

func fileTimeToUnixTime(ft uint64) int64 {
	return int64(ft)/10000000 - 11644473600
}
func (d *kmsData) getPlatformId(hostBuild int32) int32 {
	for i := 0; i < len(d.HostBuilds); i++ {
		if d.HostBuilds[i].BuildNumber <= hostBuild {
			return d.HostBuilds[i].PlatformID
		}
	}
	return d.HostBuilds[len(d.HostBuilds)-1].PlatformID
}

func (d *kmsData) getReleaseDate(hostBuild int32) int64 {
	for i := len(d.HostBuilds) - 1; i >= 0; i-- {
		if d.HostBuilds[i].BuildNumber >= hostBuild {
			return d.HostBuilds[i].ReleaseDate
		}
	}
	return d.HostBuilds[0].ReleaseDate
}

func (d *kmsData) getRandomServerType(r *mrand.Rand) int {
	for {
		idx := r.Intn(len(d.HostBuilds))
		ndr64Flag := (d.HostBuilds[idx].Flags & hostBuildFlagUseNdr64) != 0
		if ndr64Flag == useServerRpcNDR64 {
			return idx
		}
	}
}

func itoc(i int, digits int) string {
	if digits == 0 {
		return intToString(i)
	}
	return padZero(intToString(i), digits)
}

func intToString(i int) string {
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var buf [12]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	s := string(buf[pos:])
	if neg {
		return "-" + s
	}
	return s
}

func padZero(s string, width int) string {
	if len(s) >= width {
		return s
	}
	pad := make([]byte, width-len(s))
	for i := range pad {
		pad[i] = '0'
	}
	return string(pad) + s
}

// generateRandomPid mirrors kms.c generateRandomPid.
func (d *kmsData) generateRandomPid(r *mrand.Rand, index int, lang int32, hostBuild int32) string {
	if hostBuild == 0 {
		hostBuild = d.HostBuilds[d.getRandomServerType(r)].BuildNumber
	}
	csvlk := &d.CsvlkData[index]
	platformId := d.getPlatformId(hostBuild)
	keyId := rand32(r)%(csvlk.MaxKeyID-csvlk.MinKeyID) + csvlk.MinKeyID
	if lang < 1 {
		lang = int32(lcidList[r.Intn(len(lcidList))])
	}
	hostBuildRel := d.getReleaseDate(hostBuild)
	minTime := csvlk.ReleaseDate
	if hostBuildRel > minTime {
		minTime = hostBuildRel
	}
	maxTime := time.Now().Unix()
	const buildTime = int64(1538922811)
	if maxTime < buildTime {
		maxTime = buildTime
	}
	var kmsTime int64
	if maxTime > minTime {
		kmsTime = int64(rand32(r))%(maxTime-minTime) + minTime
	} else {
		kmsTime = minTime
	}
	t := time.Unix(kmsTime, 0).UTC()
	year := t.Year()
	yday := t.YearDay()
	return itoc(int(platformId), 5) + "-" +
		itoc(int(csvlk.GroupID), 5) + "-" +
		itoc(int(keyId/1000000), 3) + "-" +
		itoc(int(keyId%1000000), 6) + "-03-" +
		itoc(int(lang), 0) + "-" +
		itoc(int(hostBuild), 0) + ".0000-" +
		padZero(intToString(yday), 3) +
		itoc(year, 4)
}

// randomPidInit pre-generates ePIDs for RandomizationLevel 1 (startup).
func (d *kmsData) randomPidInit() {
	r := getRng()
	defer putRng(r)
	lang := int32(lcidArg)
	if lang < 1 {
		lang = int32(lcidList[r.Intn(len(lcidList))])
	}
	for i := 0; i < int(d.CsvlkCount); i++ {
		if kmsResponseParams[i].Epid != "" {
			continue
		}
		hb := int32(hostBuildArg)
		if hb == 0 {
			var idx int
			if ndr64Defined {
				idx = d.getRandomServerType(r)
			} else {
				idx = r.Intn(len(d.HostBuilds))
				useServerRpcNDR64 = (d.HostBuilds[idx].Flags & hostBuildFlagUseNdr64) != 0
			}
			hb = d.HostBuilds[idx].BuildNumber
		}
		kmsResponseParams[i].Epid = d.generateRandomPid(r, i, lang, hb)
		kmsResponseParams[i].EpidSource = "randomized at program start"
		kmsResponseParams[i].IsRandom = true
	}
}

func utf8ToUcs2(s string, maxUcs2 int) ([]uint16, int) {
	runes := []rune(s)
	if len(runes) > maxUcs2-1 {
		runes = runes[:maxUcs2-1]
	}
	units := utf16.Encode(runes)
	return units, len(units)
}

func ucs2ToUtf8(u []uint16) string { return string(utf16.Decode(u)) }

func writeEpidFromString(resp []byte, pid string) {
	units, n := utf8ToUcs2(pid, pidBufferSize)
	for i := 0; i < pidBufferSize*2; i++ {
		resp[respOffKmsPID+i] = 0
	}
	for i, u := range units {
		binary.LittleEndian.PutUint16(resp[respOffKmsPID+i*2:], u)
	}
	binary.LittleEndian.PutUint32(resp[respOffPIDSize:], uint32((n+1)<<1))
}
func (d *kmsData) getEpid(resp []byte, index int, hwIdOut []byte, defaultEpid string) string {
	p := kmsResponseParams[index]
	if p.Epid == "" {
		if randomizationLevel == 2 {
			r := getRng()
			defer putRng(r)
			lang := int32(lcidArg)
			hb := int32(hostBuildArg)
			pid := d.generateRandomPid(r, index, lang, hb)
			writeEpidFromString(resp, pid)
			return "randomized on every request"
		}
		writeEpidFromString(resp, defaultEpid)
		return "vlmcsd default"
	}
	if p.HwId != nil && hwIdOut != nil {
		copy(hwIdOut, p.HwId[:])
	}
	writeEpidFromString(resp, p.Epid)
	return p.EpidSource
}

func (d *kmsData) getProductIndexAll(guid []byte) (int, string) {
	lists := [][]vlmcsdData{d.AppItems, d.KmsItems, d.SkuItems}
	offset := 0
	for _, list := range lists {
		for i := len(list) - 1; i >= 0; i-- {
			if equalGuid(list[i].GUID[:], guid) {
				return offset + i, list[i].Name
			}
		}
		offset += len(list)
	}
	return -1, "Unknown"
}

func equalGuid(a, b []byte) bool {
	for i := 0; i < 16; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type kmsRequestLogInfo struct {
	Major       uint16
	Minor       uint16
	Workstation string
	ProductName string
}

func (d *kmsData) getRequestLogInfo(baseRequest []byte) kmsRequestLogInfo {
	var productName string
	idx, name := d.getProductIndexAll(baseRequest[offActID:])
	if idx < 0 {
		idx, name = d.getProductIndexAll(baseRequest[offKMSID:])
	}
	if idx < 0 {
		idx, name = d.getProductIndexAll(baseRequest[offAppID:])
	}
	productName = name
	if idx < 0 || productName == "Unknown" {
		productName = formatGuid(baseRequest[offActID:])
	}
	wname := readUcs2Fixed(baseRequest[offWorkstationName:], workstationBuf)
	major := binary.LittleEndian.Uint16(baseRequest[offVersion+2:])
	minor := binary.LittleEndian.Uint16(baseRequest[offVersion:])
	return kmsRequestLogInfo{
		Major:       major,
		Minor:       minor,
		Workstation: wname,
		ProductName: productName,
	}
}

func readUcs2Fixed(buf []byte, maxWchar int) string {
	units := make([]uint16, 0, maxWchar)
	for i := 0; i < maxWchar; i++ {
		u := binary.LittleEndian.Uint16(buf[i*2:])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return ucs2ToUtf8(units)
}

// formatGuid formats a 16-byte LE GUID as 8-4-4-4-12 lowercase hex (uuid2StringLE).
func formatGuid(g []byte) string {
	return hex4le(g[0:4]) + "-" + hex2le(g[4:6]) + "-" + hex2le(g[6:8]) + "-" + hex2be(g[8:10]) + "-" + hex6be(g[10:16])
}
func hex4le(b []byte) string { return byteHex(b[3]) + byteHex(b[2]) + byteHex(b[1]) + byteHex(b[0]) }
func hex2le(b []byte) string { return byteHex(b[1]) + byteHex(b[0]) }
func hex2be(b []byte) string { return byteHex(b[0]) + byteHex(b[1]) }
func hex6be(b []byte) string {
	var s string
	for i := 0; i < len(b); i++ {
		s += byteHex(b[i])
	}
	return s
}
func byteHex(b byte) string {
	const h = "0123456789abcdef"
	return string([]byte{h[b>>4], h[b&0xf]})
}

// createResponseBase fills the unencrypted RESPONSE fields. Returns S_OK or an
// HRESULT. hwIdOut receives the HWID to use for V6 (8 bytes).
func (d *kmsData) createResponseBase(baseRequest, baseResponse []byte, hwIdOut []byte, ipstr string) int32 {
	logInfo := d.getRequestLogInfo(baseRequest)

	var ePid string
	minClients := binary.LittleEndian.Uint32(baseRequest[offNPolicy:])
	requiredClients := uint32(1)
	if minClients >= 1 {
		requiredClients = minClients << 1
	}

	var kmsGUID [16]byte
	copy(kmsGUID[:], baseRequest[offKMSID:])
	kmsIdx, _, ePid := d.getProductIndex(kmsGUID, d.KmsItems)

	if requiredClients > 2000 {
		logger("Rejecting request with more than 1000 minimum clients (0x8007000D)\n")
		return eInvalidData
	}
	if checkClientTime {
		reqTime := fileTimeToUnixTime(binary.LittleEndian.Uint64(baseRequest[offClientTime:]))
		now := time.Now().Unix()
		diff := reqTime - now
		if diff < 0 {
			diff = -diff
		}
		if diff > 60*60*4 {
			logger("Client time differs more than 4 hours from system time (0xC004F06C)\n")
			return eClientTime
		}
	}
	if whitelistingLevel&2 != 0 && kmsIdx >= 0 && (d.KmsItems[kmsIdx].IsPreview != 0 || d.KmsItems[kmsIdx].IsRetail != 0) {
		logger("Refusing retail or beta product (0xC004F042)\n")
		return eDeclined
	}
	if whitelistingLevel&1 != 0 && kmsIdx < 0 {
		logger("Refusing unknown product (0xC004F042)\n")
		return eDeclined
	}
	if whitelistingLevel&1 != 0 && kmsIdx >= 0 {
		appIdx := d.KmsItems[kmsIdx].AppIndex
		if !equalGuid(d.AppItems[appIdx].GUID[:], baseRequest[offAppID:]) {
			logger("Refusing product with incorrect Application ID (0xC004F042)\n")
			return eDeclined
		}
	}

	ePidIndex := 0
	if kmsIdx >= 0 {
		ePidIndex = int(d.KmsItems[kmsIdx].EPidIndex)
	}

	minAnsClients := uint32(d.CsvlkData[ePidIndex].MinActiveClients)
	count := requiredClients
	if minAnsClients > count {
		count = minAnsClients
	}
	binary.LittleEndian.PutUint32(baseResponse[respOffCount:], count)

	epidSource := d.getEpid(baseResponse, ePidIndex, hwIdOut, ePid)

	binary.LittleEndian.PutUint32(baseResponse[respOffVersion:], binary.LittleEndian.Uint32(baseRequest[offVersion:]))
	copy(baseResponse[respOffCMID:], baseRequest[offCMID:offCMID+16])
	copy(baseResponse[respOffClientTime:], baseRequest[offClientTime:offClientTime+8])
	binary.LittleEndian.PutUint32(baseResponse[respOffVLActivation:], vlActivationInterval)
	binary.LittleEndian.PutUint32(baseResponse[respOffVLRenewal:], vlRenewalInterval)

	d.logActivation(ipstr, logInfo, baseResponse, epidSource)
	return sOK
}

func (d *kmsData) logActivation(ipstr string, info kmsRequestLogInfo, baseResponse []byte, epidSource string) {
	pidSize := binary.LittleEndian.Uint32(baseResponse[respOffPIDSize:])
	nchar := int(pidSize >> 1)
	if nchar > pidBufferSize {
		nchar = pidBufferSize
	}
	units := make([]uint16, 0, nchar)
	for i := 0; i < nchar; i++ {
		u := binary.LittleEndian.Uint16(baseResponse[respOffKmsPID+i*2:])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	logger("来自 %s KMSv%d.%d 计算机名 %s 系统版本 %s ePID %s (%s)",
		logClientIP(ipstr),
		info.Major,
		info.Minor,
		info.Workstation,
		info.ProductName,
		ucs2ToUtf8(units),
		epidSource,
	)
}

func logClientIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(addr, "[]")
}

// createResponseV4 builds a V4 response. Returns total response size or HRESULT.
func (d *kmsData) createResponseV4(requestV4 []byte, responseBuf []byte, ipstr string) int {
	baseRequest := requestV4[:requestBaseSize]
	if h := d.createResponseBase(baseRequest, responseBuf, nil, ipstr); h != sOK {
		return int(h)
	}
	pidSize := binary.LittleEndian.Uint32(responseBuf[respOffPIDSize:])
	postEpidPtr := v4PreEpidSize + int(pidSize)
	copy(responseBuf[postEpidPtr:], responseBuf[respOffCMID:respOffCMID+v4PostEpidSize])
	encryptSize := v4PreEpidSize + v4PostEpidSize + int(pidSize)
	aesCmacV4(responseBuf, encryptSize, responseBuf[encryptSize:])
	return encryptSize + 16
}

// createResponseV6 builds a V5 or V6 response. Returns total response size or
// HRESULT (<0 on failure).
func (d *kmsData) createResponseV6(requestV6 []byte, responseBuf []byte, ipstr string) int {
	r := getRng()
	defer putRng(r)

	major := binary.LittleEndian.Uint16(requestV6[2:])
	v6 := major > 5

	key := aesKeyV5[:]
	if v6 {
		key = aesKeyV6[:]
	}
	ctx := aesInitKey(key, v6, aesKeyBytes)

	// Decrypt IV + RequestBase + Pad (null IV) on a stack copy.
	var reqCopy [v6DecryptSize]byte
	copy(reqCopy[:], requestV6[4:4+v6DecryptSize])
	aesDecryptCbc(&ctx, nil, reqCopy[:], v6DecryptSize)
	decryptedIV := reqCopy[:16]
	decryptedRequestBase := reqCopy[16 : 16+requestBaseSize]

	// RandomXoredIVs and its SHA256 hash.
	var randomXoredIVs [16]byte
	get16RandomBytes(r, randomXoredIVs[:])
	hashArr := sha256Hash(randomXoredIVs[:])

	// RESPONSE_V6 layout in responseBuf:
	//   0  Version (4)
	//   4  IV (16)
	//   20 ResponseBase (variable PID)
	//   ... trailing fields after the variable PID
	const offRespBase = 20
	baseResponse := responseBuf[offRespBase:]

	if v6 {
		copy(responseBuf[0:4], requestV6[0:4])
		var respIV [16]byte
		get16RandomBytes(r, respIV[:])
		copy(responseBuf[4:20], respIV[:])
	} else {
		copy(responseBuf[0:4], requestV6[0:4])
		copy(responseBuf[4:20], decryptedIV)
	}

	// RandomXoredIVs = random XOR decrypted request IV.
	xorInto(randomXoredIVs[:], decryptedIV)

	var hwId [8]byte
	copy(hwId[:], defaultHwId[:])
	if h := d.createResponseBase(decryptedRequestBase, baseResponse, hwId[:], ipstr); h != sOK {
		return int(h)
	}

	pidSize := binary.LittleEndian.Uint32(baseResponse[respOffPIDSize:])
	postEpidSize := v5PostEpidSize
	if v6 {
		postEpidSize = v6PostEpidSize
	}

	// Move post-EPID fields to be contiguous after the PID.
	postEpidPtr := v6PreEpidSize + int(pidSize)
	copy(responseBuf[postEpidPtr:], baseResponse[respOffCMID:respOffCMID+v4PostEpidSize])

	// Trailing layout after PID:
	//   [0..36)    CMID, ClientTime, Count, VLActivation, VLRenewal
	//   [36..52)   RandomXoredIVs
	//   [52..84)   Hash
	//   [84..92)   HwId        (v6 only)
	//   [92..108)  XoredIVs    (v6 only)
	//   [108..124) HMAC        (v6 only)
	trail := responseBuf[postEpidPtr:]
	copy(trail[36:52], randomXoredIVs[:])
	copy(trail[52:84], hashArr[:])
	if v6 {
		copy(trail[84:92], hwId[:])
		copy(trail[92:108], decryptedIV)
	}

	// Encrypt from response->IV (offset 4). encryptSize is the pre-pad length.
	encryptSize := v6PreEpidSize - 4 + int(pidSize) + postEpidSize

	if v6 {
		createV6Hmac(responseBuf[4:], encryptSize, 0, trail[108:124])
	}

	// Slice with full remaining capacity so aesEncryptCbc has room for padding.
	encBuf := responseBuf[4:]
	encLen := encryptSize
	aesEncryptCbc(&ctx, nil, encBuf, &encLen)

	return encLen + 4
}

func xorInto(dst, src []byte) {
	for i := 0; i < 16; i++ {
		dst[i] ^= src[i]
	}
}

// createV6Hmac mirrors kms.c CreateV6Hmac. encryptStart points at the start of
// the encrypted part (response->IV, offset 4 of RESPONSE_V6). The 16-byte HMAC
// is written into hmacOut (the last 16 bytes of the encrypted part).
func createV6Hmac(encryptStart []byte, encryptSize int, tolerance int8, hmacOut []byte) {
	// The PID has already been compacted to variable length when HMAC is built,
	// so ClientTime is found from the V6 trailer start, not the fixed RESPONSE
	// struct offset.
	ctOff := encryptSize - v6PostEpidSize + 16
	ft := binary.LittleEndian.Uint64(encryptStart[ctOff:])
	timeSlot := (ft/timeC1)*timeC2 + timeC3 + uint64(tolerance)*timeC1

	var slotBytes [8]byte
	binary.LittleEndian.PutUint64(slotBytes[:], timeSlot)
	hash := sha256Hash(slotBytes[:])

	hmacKey := hash[16:32]
	hmacData := encryptStart[:encryptSize-16]
	mac := sha256Hmac(hmacKey, hmacData)
	copy(hmacOut, mac[16:32])
}
