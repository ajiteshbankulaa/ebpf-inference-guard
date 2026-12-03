package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// CanonicalJSON re-encodes JSON with sorted keys and no extraneous whitespace.
func CanonicalJSON(raw []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// SigningPayload builds the deterministic message signed by agents.
func SigningPayload(agentID, timestamp, nonce string, body []byte) ([]byte, error) {
	canon, err := CanonicalJSON(body)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canon)
	msg := fmt.Sprintf("%s\n%s\n%s\n%s", agentID, timestamp, nonce, hex.EncodeToString(sum[:]))
	return []byte(msg), nil
}

// VerifyRequest checks a base64 Ed25519 signature against the canonical payload.
func VerifyRequest(pubKeyB64, sigB64, agentID, ts, nonce string, body []byte) error {
	pub, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid agent public key")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature encoding")
	}
	msg, err := SigningPayload(agentID, ts, nonce, body)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("signature verification failed")
	}
	return nil
}

// SignReceipt signs a gateway receipt summary string using the gateway's Ed25519 key.
func SignReceipt(priv ed25519.PrivateKey, payload string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(payload)))
}
