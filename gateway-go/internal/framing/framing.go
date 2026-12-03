package framing

import (
	"encoding/binary"
	"errors"
)

const (
	HeaderSize = 24
	SigSize    = 64
	Magic      = 0x49475244 // "IGRD"
	Version    = 1
	FlagHasSig = 0x01
)

// EncodeFrame builds a UDP payload matching struct guard_hdr in shield.bpf.c.
func EncodeFrame(agentID [16]byte, payload []byte, sig [SigSize]byte) ([]byte, error) {
	if agentID == ([16]byte{}) || len(payload) == 0 {
		return nil, errors.New("non-zero agent_id and non-empty payload required")
	}
	sigOff := HeaderSize + len(payload)
	out := make([]byte, sigOff+SigSize)
	binary.BigEndian.PutUint32(out[0:4], Magic)
	out[4] = Version
	out[5] = FlagHasSig
	binary.BigEndian.PutUint16(out[6:8], uint16(sigOff))
	copy(out[8:24], agentID[:])
	copy(out[24:sigOff], payload)
	copy(out[sigOff:], sig[:])
	return out, nil
}

// ValidateFrame mirrors the exact XDP bounds/header checks in shield.bpf.c.
func ValidateFrame(pkt []byte) error {
	if len(pkt) < HeaderSize+1+SigSize {
		return errors.New("packet too short")
	}
	if binary.BigEndian.Uint32(pkt[0:4]) != Magic || pkt[4] != Version || (pkt[5]&FlagHasSig) == 0 {
		return errors.New("invalid magic, version, or flags")
	}
	var zero [16]byte
	if string(pkt[8:24]) == string(zero[:]) {
		return errors.New("zero agent_id")
	}
	sigOff := int(binary.BigEndian.Uint16(pkt[6:8]))
	if sigOff < HeaderSize+1 || sigOff+SigSize > len(pkt) {
		return errors.New("invalid sig_offset")
	}
	return nil
}
