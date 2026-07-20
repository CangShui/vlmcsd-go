package main

import (
	"encoding/binary"
	"net"
	"strconv"
	"sync"
	"time"
)

// requestBufPool reduces per-request heap allocations and GC pressure by
// reusing byte slices across RPC requests.
var requestBufPool = sync.Pool{
	New: func() any { return make([]byte, 0, 4096) },
}

// RPC packet types and flags (rpc.h).
const (
	rpcPtRequest         = 0
	rpcPtResponse        = 2
	rpcPtFault           = 3
	rpcPtBindReq         = 11
	rpcPtBindAck         = 12
	rpcPtAlterContextReq = 14
	rpcPtAlterContextAck = 15

	rpcPfFirst   = 1
	rpcPfLast    = 2
	rpcPfNotExec = 32

	rpcBindAccept = 0
	rpcBindNack   = 2
	rpcBindAck    = 3

	rpcSyntaxUnsupported         = 2
	rpcAbstractSyntaxUnsupported = 1

	rpcNcaUnkIf      = 0x1c010003
	rpcNcaProtoError = 0x1c01000b

	rpcBtfnSecContextMultiplex = 1
	rpcBtfnKeepOrphan          = 2

	rpcInvalidCtx = uint16(0xffff)
)

// 16-byte GUIDs used in bind negotiation (rpc.c).
var transferSyntaxNDR32 = [16]byte{
	0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11,
	0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
}
var interfaceUuid = [16]byte{
	0x75, 0x21, 0xc8, 0x51, 0x4e, 0x84, 0x50, 0x47,
	0xB0, 0xD8, 0xEC, 0x25, 0x55, 0x55, 0xBC, 0x06,
}
var transferSyntaxNDR64 = [16]byte{
	0x33, 0x05, 0x71, 0x71, 0xba, 0xbe, 0x37, 0x49,
	0x83, 0x19, 0xb5, 0xdb, 0xef, 0x9c, 0xcc, 0x36,
}
var bindTimeFeatureNegotiation = [16]byte{
	0x2c, 0x1c, 0xb7, 0x6c, 0x12, 0x98, 0x40, 0x45,
	0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// RPC header (16 bytes), all little-endian on the wire except DataRepresentation
// which is sent as a big-endian 0x10000000 (bytes 10 00 00 00).
type rpcHeader struct {
	VersionMajor       uint8
	VersionMinor       uint8
	PacketType         uint8
	PacketFlags        uint8
	DataRepresentation uint32
	FragLength         uint16
	AuthLength         uint16
	CallId             uint32
}

// Per-connection RPC state.
type rpcState struct {
	NdrCtx   uint16
	Ndr64Ctx uint16
	CallId   uint32
}

func (s *rpcState) createRpcHeader(packetType uint8, size int) rpcHeader {
	return rpcHeader{
		PacketType:         packetType,
		PacketFlags:        rpcPfFirst | rpcPfLast,
		VersionMajor:       5,
		VersionMinor:       0,
		AuthLength:         0,
		DataRepresentation: 0x10000000,
		CallId:             s.CallId,
		FragLength:         uint16(size),
	}
}

// rpcServer is the main RPC server loop for one connection.
func rpcServer(conn net.Conn, rpcAssocGroup uint32, ipstr string, d *kmsData) {
	s := &rpcState{NdrCtx: rpcInvalidCtx, Ndr64Ctx: rpcInvalidCtx, CallId: 2}
	timeout := time.Duration(serverTimeout) * time.Second

	for {
		conn.SetReadDeadline(time.Now().Add(timeout))
		var hdrBuf [16]byte
		if !recvExact(conn, hdrBuf[:]) {
			return
		}
		hdr := rpcHeader{
			VersionMajor:       hdrBuf[0],
			VersionMinor:       hdrBuf[1],
			PacketType:         hdrBuf[2],
			PacketFlags:        hdrBuf[3],
			DataRepresentation: binary.BigEndian.Uint32(hdrBuf[4:8]),
			FragLength:         binary.LittleEndian.Uint16(hdrBuf[8:10]),
			AuthLength:         binary.LittleEndian.Uint16(hdrBuf[10:12]),
			CallId:             binary.LittleEndian.Uint32(hdrBuf[12:16]),
		}
		s.CallId = hdr.CallId

		var action int
		switch hdr.PacketType {
		case rpcPtBindReq:
			action = 0
		case rpcPtRequest:
			action = 1
		case rpcPtAlterContextReq:
			action = 2
		default:
			return
		}

		requestLen := int(hdr.FragLength) - 16
		if requestLen < 0 || requestLen > 4608 {
			return
		}
		// Reuse pooled buffer to reduce GC pressure under high concurrency.
		pooled := requestBufPool.Get().([]byte)
		if cap(pooled) < requestLen {
			pooled = make([]byte, requestLen)
		} else {
			pooled = pooled[:requestLen]
		}
		requestBuf := pooled
		conn.SetReadDeadline(time.Now().Add(timeout))
		if !recvExact(conn, requestBuf) {
			requestBufPool.Put(pooled)
			return
		}

		respPktType, respBody, ok := s.handlePacket(action, requestBuf, conn, rpcAssocGroup, ipstr, d)
		requestBufPool.Put(pooled)
		if !ok {
			return
		}

		// Build response header echoing the request header.
		respHdr := hdr
		respHdr.PacketType = respPktType
		if respPktType == rpcPtFault {
			respHdr.PacketFlags = rpcPfFirst | rpcPfLast | rpcPfNotExec
		} else if respPktType == rpcPtAlterContextAck {
			respHdr.PacketFlags = rpcPfFirst | rpcPfLast
		}
		totalLen := 16 + len(respBody)
		respHdr.FragLength = uint16(totalLen)

		var out []byte
		out = append(out, encodeRpcHeader(respHdr)...)
		out = append(out, respBody...)
		conn.SetWriteDeadline(time.Now().Add(timeout))
		if !sendAll(conn, out) {
			return
		}

		if disconnectImmediately && (respHdr.PacketType == rpcPtResponse || respHdr.PacketType == rpcPtFault) {
			return
		}
	}
}

func encodeRpcHeader(h rpcHeader) []byte {
	b := make([]byte, 16)
	b[0] = h.VersionMajor
	b[1] = h.VersionMinor
	b[2] = h.PacketType
	b[3] = h.PacketFlags
	binary.BigEndian.PutUint32(b[4:8], h.DataRepresentation)
	binary.LittleEndian.PutUint16(b[8:10], h.FragLength)
	binary.LittleEndian.PutUint16(b[10:12], h.AuthLength)
	binary.LittleEndian.PutUint32(b[12:16], h.CallId)
	return b
}

// handlePacket dispatches a bind/request/alter-context packet. Returns the
// response packet type, response body, and ok=false to drop the connection.
func (s *rpcState) handlePacket(action int, requestBuf []byte, conn net.Conn, rpcAssocGroup uint32, ipstr string, d *kmsData) (uint8, []byte, bool) {
	switch action {
	case 0, 2: // bind / alter-context
		var packetType uint8 = rpcPtBindReq
		if action == 2 {
			packetType = rpcPtAlterContextReq
		}
		return s.rpcBind(requestBuf, conn, rpcAssocGroup, packetType, d)
	case 1: // request
		return s.rpcRequest(requestBuf, ipstr, d)
	}
	return 0, nil, false
}

// checkRpcBindSize verifies the bind request is large enough.
func checkRpcBindSize(requestBuf []byte) bool {
	if len(requestBuf) < 12 {
		return false
	}
	numCtxItems := binary.LittleEndian.Uint32(requestBuf[8:12])
	need := 12 + int(numCtxItems)*44
	return len(requestBuf) >= need
}

// rpcBind handles a bind or alter-context request and returns the ack body.
func (s *rpcState) rpcBind(requestBuf []byte, conn net.Conn, rpcAssocGroup uint32, packetType uint8, d *kmsData) (uint8, []byte, bool) {
	if !checkRpcBindSize(requestBuf) {
		return 0, nil, false
	}
	maxXmit := binary.LittleEndian.Uint16(requestBuf[0:2])
	maxRecv := binary.LittleEndian.Uint16(requestBuf[2:4])
	numCtxItems := binary.LittleEndian.Uint32(requestBuf[8:12])

	// Determine the secondary address (local port) for bind requests. For
	// alter-context requests vlmcsd leaves it empty.
	portNumberSize := 0
	var secondaryAddr [6]byte
	if conn != nil && packetType == rpcPtBindReq {
		if tcp, ok := conn.LocalAddr().(*net.TCPAddr); ok {
			ps := strconv.Itoa(tcp.Port)
			if len(ps) < 6 {
				copy(secondaryAddr[:], ps)
				portNumberSize = len(ps) + 1
			}
		}
	}

	isNDR64possible := false
	for i := uint32(0); i < numCtxItems; i++ {
		item := requestBuf[12+int(i)*44:]
		ctxId := binary.LittleEndian.Uint16(item[0:2])
		ts := item[24:40] // transfer syntax GUID
		if equalGuid(ts, transferSyntaxNDR32[:]) {
			s.NdrCtx = ctxId
		}
		if useServerRpcNDR64 && equalGuid(ts, transferSyntaxNDR64[:]) {
			isNDR64possible = true
			s.Ndr64Ctx = ctxId
		}
	}

	// Build the bind ack body. vlmcsd has a padding quirk: when the secondary
	// address is shorter than 3 bytes, the response struct is shifted back 4
	// bytes so the MaxXmit/MaxRecv fields drop out of the on-wire body (they
	// overlap the RPC header CallId which the client ignores in that case).
	//   unshifted (port >= 3 digits): MaxXmit(2) MaxRecv(2) AssocGroup(4)
	//                                 SecAddrLen(2) SecAddr(6) NumResults(4) Results
	//   shifted  (port <  3 digits): AssocGroup(4) SecAddrLen(2) SecAddr(6)
	//                                 NumResults(4) Results
	body := make([]byte, 0, 32+int(numCtxItems)*24)
	if portNumberSize >= 3 {
		body = append(body, byte(maxXmit), byte(maxXmit>>8), byte(maxRecv), byte(maxRecv>>8))
	}
	body = append(body, byte(rpcAssocGroup), byte(rpcAssocGroup>>8), byte(rpcAssocGroup>>16), byte(rpcAssocGroup>>24))
	body = append(body, byte(portNumberSize), byte(portNumberSize>>8))
	body = append(body, secondaryAddr[:]...)
	body = append(body, byte(numCtxItems), byte(numCtxItems>>8), byte(numCtxItems>>16), byte(numCtxItems>>24))

	for i := uint32(0); i < numCtxItems; i++ {
		item := requestBuf[12+int(i)*44:]
		ts := item[24:40]
		ifUuid := item[4:20]
		isInterface := equalGuid(ifUuid, interfaceUuid[:])

		var result [24]byte
		// Default: NACK.
		binary.LittleEndian.PutUint16(result[0:2], rpcBindNack)
		nackReason := uint16(rpcAbstractSyntaxUnsupported)
		if isInterface {
			nackReason = rpcSyntaxUnsupported
		}

		switch {
		case isInterface && !isNDR64possible && equalGuid(ts, transferSyntaxNDR32[:]):
			binary.LittleEndian.PutUint16(result[0:2], rpcBindAccept)
			binary.LittleEndian.PutUint16(result[2:4], rpcBindAccept)
			binary.LittleEndian.PutUint32(result[20:24], 2)
			copy(result[4:20], transferSyntaxNDR32[:])
		case equalGuid(ts, transferSyntaxNDR64[:]):
			if useServerRpcNDR64 && isInterface && isNDR64possible {
				binary.LittleEndian.PutUint16(result[0:2], rpcBindAccept)
				binary.LittleEndian.PutUint16(result[2:4], rpcBindAccept)
				binary.LittleEndian.PutUint32(result[20:24], 1)
				copy(result[4:20], transferSyntaxNDR64[:])
			} else {
				if !useServerRpcNDR64 {
					nackReason = rpcSyntaxUnsupported
				}
				binary.LittleEndian.PutUint16(result[2:4], nackReason)
			}
		case btfnMatch(ts):
			if useServerRpcBTFN {
				binary.LittleEndian.PutUint16(result[0:2], rpcBindAck)
				// AckReason = requested feature mask (WORD at offset 8 of the GUID) & 3.
				mask := binary.LittleEndian.Uint16(ts[8:10]) & (rpcBtfnSecContextMultiplex | rpcBtfnKeepOrphan)
				binary.LittleEndian.PutUint16(result[2:4], mask)
			} else {
				binary.LittleEndian.PutUint16(result[2:4], rpcSyntaxUnsupported)
			}
		default:
			binary.LittleEndian.PutUint16(result[2:4], nackReason)
		}
		body = append(body, result[:]...)
	}

	respType := uint8(rpcPtBindAck)
	if packetType == rpcPtAlterContextReq {
		respType = rpcPtAlterContextAck
	}
	_ = d
	return respType, body, true
}

func btfnMatch(ts []byte) bool {
	for i := 0; i < 8; i++ {
		if ts[i] != bindTimeFeatureNegotiation[i] {
			return false
		}
	}
	return true
}

// rpcRequest handles a KMS request packet and returns the response body.
func (s *rpcState) rpcRequest(requestBuf []byte, ipstr string, d *kmsData) (uint8, []byte, bool) {
	if len(requestBuf) < 8 {
		return rpcPtFault, sendErrorBody(rpcNcaProtoError), true
	}
	ctx := binary.LittleEndian.Uint16(requestBuf[4:6])
	opnum := binary.LittleEndian.Uint16(requestBuf[6:8])
	_ = opnum

	var isNdr64 bool
	if ctx == s.Ndr64Ctx && s.Ndr64Ctx != rpcInvalidCtx {
		isNdr64 = true
	} else if ctx == s.NdrCtx && s.NdrCtx != rpcInvalidCtx {
		isNdr64 = false
	} else {
		return rpcPtFault, sendErrorBody(rpcNcaUnkIf), true
	}

	var requestData []byte
	var respHeaderSize int
	if isNdr64 {
		if len(requestBuf) < 28 {
			return rpcPtFault, sendErrorBody(rpcNcaProtoError), true
		}
		dataLen := binary.LittleEndian.Uint64(requestBuf[8:16])
		dataSize := binary.LittleEndian.Uint64(requestBuf[16:24])
		_ = dataSize
		requestData = requestBuf[24:]
		if uint64(len(requestData)) < dataLen {
			return rpcPtFault, sendErrorBody(rpcNcaProtoError), true
		}
		requestData = requestData[:dataLen]
		respHeaderSize = 24 // AllocHint(4)+Ctx(2)+Cancel(1)+Pad(1)+Ndr64{DataLen(8)+DataSizeMax(8)+DataSizeIs(8)}
	} else {
		if len(requestBuf) < 16 {
			return rpcPtFault, sendErrorBody(rpcNcaProtoError), true
		}
		dataLen := binary.LittleEndian.Uint32(requestBuf[8:12])
		dataSize := binary.LittleEndian.Uint32(requestBuf[12:16])
		_ = dataSize
		requestData = requestBuf[16:]
		if uint32(len(requestData)) < dataLen {
			return rpcPtFault, sendErrorBody(rpcNcaProtoError), true
		}
		requestData = requestData[:dataLen]
		respHeaderSize = 16 // AllocHint(4)+Ctx(2)+Cancel(1)+Pad(1)+Ndr{DataLen(4)+DataSizeMax(4)+DataSizeIs(4)}
	}

	// Check minimum size for a V4 request.
	minReq := requestBaseSize + 16 // REQUEST_V4
	if isNdr64 {
		minReq += 8 // RPC_REQUEST64 has 8 more bytes of Ndr header than RPC_REQUEST
	}
	if len(requestData) < minReq-16 {
		// Allow requests at least sizeof(REQUEST_V4) measured from requestData.
		if len(requestData) < requestBaseSize+16 {
			return rpcPtFault, sendErrorBody(rpcNcaProtoError), true
		}
	}
	_ = minReq

	// Major version from first DWORD of data (>>16) - 4 = handler index.
	if len(requestData) < 4 {
		return rpcPtFault, sendErrorBody(rpcNcaProtoError), true
	}
	version := binary.LittleEndian.Uint32(requestData[0:4])
	majorIndex := int(version>>16) - 4
	minor := uint16(version & 0xffff)
	if majorIndex >= 3 || minor != 0 {
		return rpcPtFault, sendErrorBody(rpcNcaProtoError), true
	}

	// Build the KMS response into a stack scratch buffer. This removes one
	// allocation from the hot request path.
	var respScratch [maxResponseSize + 64]byte
	respBuf := respScratch[:]
	var responseSize int
	switch majorIndex {
	case 0:
		responseSize = d.createResponseV4(requestData, respBuf, ipstr)
	case 1, 2:
		responseSize = d.createResponseV6(requestData, respBuf, ipstr)
	}

	// responseSize < 0 means HRESULT error.
	var retCode int32
	if responseSize < 0 {
		retCode = int32(responseSize)
		responseSize = 0
	}

	// Assemble the RPC_RESPONSE body.
	body := make([]byte, 0, respHeaderSize+responseSize+4+4)
	// AllocHint placeholder (filled below).
	allocHintOff := len(body)
	body = append(body, 0, 0, 0, 0)
	// ContextId
	body = append(body, byte(ctx), byte(ctx>>8))
	// CancelCount + Pad1
	body = append(body, 0, 0)
	// Ndr header
	ndrStart := len(body)
	if isNdr64 {
		if responseSize < 0 {
			responseSize = 0
		}
		// DataLength, DataSizeMax, DataSizeIs (each u64)
		body = appendU64(body, uint64(responseSize))
		body = appendU64(body, 0x00020000)
		body = appendU64(body, uint64(responseSize))
	} else {
		body = appendU32(body, uint32(responseSize))
		body = appendU32(body, 0x00020000)
		body = appendU32(body, uint32(responseSize))
	}
	// Data
	body = append(body, respBuf[:responseSize]...)
	// Return code
	body = appendU32(body, uint32(retCode))
	// Pad to 4-byte alignment of the NDR stub length.
	stubLen := len(body) - 8 // bytes after AllocHint..Ctx..Cancel (8 bytes header)
	_ = ndrStart
	pad := ((^stubLen & 3) + 1) & 3
	for i := 0; i < pad; i++ {
		body = append(body, 0)
	}
	// AllocHint = stubLen + pad (full body length minus the 8-byte RPC header).
	binary.LittleEndian.PutUint32(body[allocHintOff:], uint32(stubLen+pad))

	return rpcPtResponse, body, true
}

func sendErrorBody(code uint32) []byte {
	b := make([]byte, 32)
	// AllocHint(4)=32, ContextId(2)=0, CancelCount(1)+Pad1(1)=0,0, Error.Code(4), Error.Padding(4)
	binary.LittleEndian.PutUint32(b[0:4], 32)
	binary.LittleEndian.PutUint32(b[8:12], code)
	// bytes 4..8 = ContextId+Cancel+Pad = 0; 12..16 = padding = 0; 16..32 = zeros
	return b
}

func appendU32(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}
func appendU64(b []byte, v uint64) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24), byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56))
}
