package main

// Crypto primitives for the KMS protocol.
//
// KMS uses a modified AES-128 for V5/V6 (V6 applies three extra XOR tweaks to
// the expanded key schedule) and a 160-bit (20-byte) Rijndael key for the V4
// CMAC. Because the key schedules are non-standard, a self-contained AES
// implementation is required. SHA-256 and HMAC-SHA-256 are standard and reuse
// the Go crypto packages.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

const (
	aesKeyBytes   = 16
	aesBlockBytes = 16
	aesBlockWords = aesBlockBytes / 4
	v4KeyBytes    = 20 // 160-bit Rijndael key (11 rounds)
)

// Pre-shared KMS keys (from vlmcsd crypto.c).
var aesKeyV4 = [20]byte{
	0x05, 0x3D, 0x83, 0x07, 0xF9, 0xE5, 0xF0, 0x88, 0xEB, 0x5E,
	0xA6, 0x68, 0x6C, 0xF0, 0x37, 0xC7, 0xE4, 0xEF, 0xD2, 0xD6,
}

var aesKeyV5 = [16]byte{
	0xCD, 0x7E, 0x79, 0x6F, 0x2A, 0xB2, 0x5D, 0xCB,
	0x55, 0xFF, 0xC8, 0xEF, 0x83, 0x64, 0xC4, 0x70,
}

var aesKeyV6 = [16]byte{
	0xA9, 0x4A, 0x41, 0x95, 0xE2, 0x01, 0x43, 0x2D,
	0x9B, 0xCB, 0x46, 0x04, 0x05, 0xD8, 0x4A, 0x21,
}

var sBox = [256]byte{
	0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
	0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
	0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
	0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
	0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
	0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
	0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
	0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
	0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
	0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
	0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
	0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
	0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
	0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
	0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
	0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
}

var sBoxR = func() [256]byte {
	var r [256]byte
	for i := 0; i < 256; i++ {
		r[sBox[i]] = byte(i)
	}
	return r
}()

var rcon = [11]uint32{
	0x00000000, 0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
	0x20000000, 0x40000000, 0x80000000, 0x1B000000, 0x36000000,
}

// aesCtx is a Rijndael context supporting 128/160-bit keys.
type aesCtx struct {
	key    [48]uint32 // up to (11+1)*4 dwords
	rounds int
}

func ror32(v uint32, n uint) uint32 { return (v << (32 - n)) | (v >> n) }

func bswap32(v uint32) uint32 {
	return (v&0xff)<<24 | (v&0xff00)<<8 | (v>>8)&0xff00 | (v>>24)&0xff
}

func mul2(w uint32) uint32 { return ((w & 0x7f7f7f7f) << 1) ^ (((w & 0x80808080) >> 7) * 0x1b) }
func mul3(w uint32) uint32 { return mul2(w) ^ w }
func mul4(w uint32) uint32 { return mul2(mul2(w)) }
func mul8(w uint32) uint32 { return mul2(mul2(mul2(w))) }
func mul9(w uint32) uint32 { return mul8(w) ^ w }
func mulB(w uint32) uint32 { return mul8(w) ^ mul3(w) }
func mulD(w uint32) uint32 { return mul8(w) ^ mul4(w) ^ w }
func mulE(w uint32) uint32 { return mul8(w) ^ mul4(w) ^ mul2(w) }

func subDword(v uint32) uint32 {
	return uint32(sBox[byte(v)]) | uint32(sBox[byte(v>>8)])<<8 | uint32(sBox[byte(v>>16)])<<16 | uint32(sBox[byte(v>>24)])<<24
}

// aesInitKey expands a Rijndael key. When isV6 is true the three KMSv6 key
// schedule tweaks are applied (matching vlmcsd AesInitKey).
func aesInitKey(key []byte, isV6 bool, keyBytesArg int) aesCtx {
	var c aesCtx
	keyDwords := keyBytesArg / 4
	c.rounds = keyDwords + 6

	// Copy the raw key words (little-endian, as the C code reads DWORDs from a
	// little-endian host view of the key bytes).
	for i := 0; i < keyDwords; i++ {
		c.key[i] = binary.LittleEndian.Uint32(key[i*4:])
	}

	for i := keyDwords; i < (c.rounds+1)<<2; i++ {
		temp := c.key[i-1]
		if i%keyDwords == 0 {
			// C: temp = BE32(SubDword(ROR32(BE32(temp), 24)) ^ RCon[i/k])
			b0 := byte(temp)
			b1 := byte(temp >> 8)
			b2 := byte(temp >> 16)
			b3 := byte(temp >> 24)
			// BE32(temp) (b0 is the first/least-significant memory byte) as a
			// big-endian word is b0<<24|b1<<16|b2<<8|b3. ROR32(.,24) rotates the
			// big-endian bytes left by one: b1 b2 b3 b0.
			rot := uint32(b1)<<24 | uint32(b2)<<16 | uint32(b3)<<8 | uint32(b0)
			temp = bswap32(subDword(rot) ^ rcon[i/keyDwords])
		}
		c.key[i] = c.key[i-keyDwords] ^ temp
	}

	if isV6 {
		// _p[4*16] ^= 0x73; _p[6*16] ^= 0x09; _p[8*16] ^= 0xE4 (byte view).
		var kb [(11 + 1) * 16]byte
		for i := 0; i < (c.rounds+1)*4; i++ {
			binary.LittleEndian.PutUint32(kb[i*4:], c.key[i])
		}
		kb[4*16] ^= 0x73
		kb[6*16] ^= 0x09
		kb[8*16] ^= 0xE4
		for i := 0; i < (c.rounds+1)*4; i++ {
			c.key[i] = binary.LittleEndian.Uint32(kb[i*4:])
		}
	}

	return c
}

func xorBlock(in, out []byte) {
	for i := 0; i < aesBlockWords; i++ {
		d := binary.LittleEndian.Uint32(out[i*4:]) ^ binary.LittleEndian.Uint32(in[i*4:])
		binary.LittleEndian.PutUint32(out[i*4:], d)
	}
}

func addRoundKey(state, rk []byte) { xorBlock(rk, state) }

func subBytes(state []byte) {
	for i := 0; i < aesBlockBytes; i++ {
		state[i] = sBox[state[i]]
	}
}

func subBytesR(state []byte) {
	for i := 0; i < aesBlockBytes; i++ {
		state[i] = sBoxR[state[i]]
	}
}

func shiftRows(state []byte) {
	var b [16]byte
	copy(b[:], state)
	for i := 0; i < aesBlockBytes; i++ {
		state[i] = b[(i+((i&3)<<2))&0xf]
	}
}

func shiftRowsR(state []byte) {
	var b [16]byte
	copy(b[:], state)
	for i := 0; i < aesBlockBytes; i++ {
		state[i] = b[(i-((i&0x3)<<2))&0xf]
	}
}

func mixColumns(state []byte) {
	for i := 0; i < aesBlockWords; i++ {
		w := binary.LittleEndian.Uint32(state[i*4:])
		out := mul2(w) ^ ror32(mul3(w), 8) ^ ror32(w, 16) ^ ror32(w, 24)
		binary.LittleEndian.PutUint32(state[i*4:], out)
	}
}

func mixColumnsR(state []byte) {
	for i := 0; i < aesBlockWords; i++ {
		w := binary.LittleEndian.Uint32(state[i*4:])
		out := mulE(w) ^ ror32(mulB(w), 8) ^ ror32(mulD(w), 16) ^ ror32(mul9(w), 24)
		binary.LittleEndian.PutUint32(state[i*4:], out)
	}
}

func roundKeyBytes(c *aesCtx, off int) []byte {
	var b [16]byte
	binary.LittleEndian.PutUint32(b[0:], c.key[off])
	binary.LittleEndian.PutUint32(b[4:], c.key[off+1])
	binary.LittleEndian.PutUint32(b[8:], c.key[off+2])
	binary.LittleEndian.PutUint32(b[12:], c.key[off+3])
	return b[:]
}

func (c *aesCtx) encryptBlock(block []byte) {
	i := 0
	for {
		addRoundKey(block, roundKeyBytes(c, i))
		subBytes(block)
		shiftRows(block)
		if i >= (c.rounds-1)<<2 {
			break
		}
		mixColumns(block)
		i += 4
	}
	addRoundKey(block, roundKeyBytes(c, c.rounds<<2))
}

func (c *aesCtx) decryptBlock(block []byte) {
	addRoundKey(block, roundKeyBytes(c, c.rounds<<2))
	i := (c.rounds - 1) << 2
	for {
		shiftRowsR(block)
		subBytesR(block)
		addRoundKey(block, roundKeyBytes(c, i))
		if i == 0 {
			break
		}
		mixColumnsR(block)
		i -= 4
	}
}

// aesEncryptCbc encrypts data in place using CBC with PKCS7 padding. iv may be
// nil to use a zero IV (as KMS does for the V5/V6 payload). plen is updated to
// the padded length.
func aesEncryptCbc(c *aesCtx, iv, data []byte, plen *int) {
	pad := (^*plen & (aesBlockBytes - 1)) + 1
	for i := 0; i < pad; i++ {
		data[*plen+i] = byte(pad)
	}
	*plen += pad

	if iv != nil {
		xorBlock(iv, data)
	}
	c.encryptBlock(data)

	for i := *plen - aesBlockBytes; i != 0; i -= aesBlockBytes {
		xorBlock(data, data[aesBlockBytes:])
		data = data[aesBlockBytes:]
		c.encryptBlock(data)
	}
}

// aesDecryptCbc decrypts data in place using CBC. iv may be nil for a zero IV.
func aesDecryptCbc(c *aesCtx, iv, data []byte, length int) {
	for off := length - aesBlockBytes; off > 0; off -= aesBlockBytes {
		c.decryptBlock(data[off:])
		xorBlock(data[off-aesBlockBytes:], data[off:])
	}
	c.decryptBlock(data)
	if iv != nil {
		xorBlock(iv, data)
	}
}

// aesCmacV4 computes the KMSv4 CMAC over message (messageSize bytes; the
// caller must ensure room for one block of 0x80 padding after the message).
func aesCmacV4(message []byte, messageSize int, macOut []byte) {
	ctx := aesInitKey(aesKeyV4[:], false, v4KeyBytes)
	var mac [aesBlockBytes]byte

	for i := 0; i < aesBlockBytes; i++ {
		message[messageSize+i] = 0
	}
	message[messageSize] = 0x80

	for i := 0; i <= messageSize; i += aesBlockBytes {
		xorBlock(message[i:], mac[:])
		ctx.encryptBlock(mac[:])
	}
	copy(macOut, mac[:])
}

func sha256Hash(data []byte) [32]byte { return sha256.Sum256(data) }

// sha256Hmac computes HMAC-SHA256 with a 16-byte key (as used by KMSv6) and
// returns the 32-byte digest. vlmcsd only ever uses the last 16 bytes.
func sha256Hmac(key, data []byte) [32]byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
