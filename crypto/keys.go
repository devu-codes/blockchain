package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
)

const (
	privKeyLen = 64
	pubKeyLen  = 32
	seedLen    = 32
)

type PrivateKey struct {
	key ed25519.PrivateKey
}

// Generate a new private key which lies on the ed25519 curve
// returns a pointer to the PrivateKey struct which contains the private key
// of 64 bytes
func GeneratePrivateKey() *PrivateKey {
	seed := make([]byte, seedLen)
	_, err := io.ReadFull(rand.Reader, seed)
	if err != nil {
		panic(err)
	}
	return &PrivateKey{
		key: ed25519.NewKeyFromSeed(seed),
	}
}

func (pk *PrivateKey) Bytes() []byte {
	return pk.key
}

// Sign message with private key
func (pk *PrivateKey) Sign(msg []byte) *Signature {
	return &Signature{
		value: ed25519.Sign(pk.key, msg),
	}
}

// Returns public key derived from private key
func (pk *PrivateKey) Public() *PublicKey {
	b := make([]byte, pubKeyLen)
	copy(b, pk.key[32:]) // copy last 32 bytes

	return &PublicKey{
		key: b,
	}
}

type PublicKey struct {
	key ed25519.PublicKey
}

func (pk *PublicKey) Bytes() []byte {
	return pk.key
}

type Signature struct {
	value []byte
}

func (s *Signature) Bytes() []byte {
	return s.value
}

func (s *Signature) Verify(msg []byte, pk *PublicKey) bool {
	return ed25519.Verify(pk.key, msg, s.value)
}
