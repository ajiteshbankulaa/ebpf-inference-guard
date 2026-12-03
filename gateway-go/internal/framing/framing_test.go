package framing

import "testing"

func TestEncodeAndValidateFrame(t *testing.T) {
	var id [16]byte
	id[0] = 0x42
	var sig [SigSize]byte
	sig[0] = 0x99

	pkt, err := EncodeFrame(id, []byte(`{"job":"test"}`), sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateFrame(pkt); err != nil {
		t.Fatalf("valid frame rejected: %v", err)
	}

	badMagic := append([]byte(nil), pkt...)
	badMagic[0] = 'X'
	if ValidateFrame(badMagic) == nil {
		t.Fatal("expected bad magic failure")
	}

	if ValidateFrame(pkt[:20]) == nil {
		t.Fatal("expected short packet failure")
	}
}
