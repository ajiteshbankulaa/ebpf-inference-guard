package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestCanonicalVerifyAndTamperDetection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	bodyA := []byte(`{"z":1,"a":"hi"}`)
	bodyB := []byte(`{ "a" : "hi" , "z" : 1 }`)

	msg, err := SigningPayload("agent-1", "1700000000000", "n1", bodyA)
	if err != nil {
		t.Fatal(err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))

	if err := VerifyRequest(pubB64, sigB64, "agent-1", "1700000000000", "n1", bodyB); err != nil {
		t.Fatalf("canonical JSON equivalence failed: %v", err)
	}
	if err := VerifyRequest(pubB64, sigB64, "agent-1", "1700000000000", "n1", []byte(`{"a":"tampered","z":1}`)); err == nil {
		t.Fatal("expected tampered body to fail verification")
	}
}
