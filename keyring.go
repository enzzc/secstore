package secstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// KeySize is the size in bytes of every key handled by this package (AES-256).
const KeySize = 32

// KeyWrapper wraps and unwraps data encryption keys with a key encryption key.
//
// Keyring is the in-process implementation. Anything else (a KMS, an HSM,
// Vault transit...) can be plugged in by implementing this interface.
type KeyWrapper interface {
	// Wrap encrypts dek, authenticating aad, and returns the identifier of
	// the KEK that was used along with the wrapped key.
	Wrap(ctx context.Context, dek, aad []byte) (kekID string, wrapped []byte, err error)
	// Unwrap decrypts a key previously returned by Wrap.
	//
	// kekID is read back from the database, so anyone with write access
	// to it controls the value. Implementations should only accept IDs
	// they issued (for example, check them against an allowlist rather
	// than building a KMS key name from them).
	Unwrap(ctx context.Context, kekID string, wrapped, aad []byte) ([]byte, error)
}

// Keyring is a set of AES-256-GCM key encryption keys held in memory.
// New DEKs are always wrapped with the primary key; any key in the ring can
// unwrap. Rotating means adding a new key, making it primary, then calling
// Store.RewrapAll for the old one before removing it.
//
// Wrapping uses random 96-bit nonces, so a single KEK should wrap well under
// 2^32 DEKs in its lifetime. Every Put and every rewrap counts as one.
// Rotate long before reaching that.
type Keyring struct {
	primary string
	aeads   map[string]cipher.AEAD
}

var _ KeyWrapper = (*Keyring)(nil)

// NewKeyring builds a Keyring from raw 32-byte keys indexed by ID.
func NewKeyring(primaryID string, keys map[string][]byte) (*Keyring, error) {
	if _, ok := keys[primaryID]; !ok {
		return nil, fmt.Errorf("secstore: primary kek %q not in keyring", primaryID)
	}
	aeads := make(map[string]cipher.AEAD, len(keys))
	for id, key := range keys {
		if id == "" {
			return nil, errors.New("secstore: empty kek id")
		}
		aead, err := newAEAD(key)
		if err != nil {
			return nil, fmt.Errorf("secstore: kek %q: %w", id, err)
		}
		aeads[id] = aead
	}
	return &Keyring{primary: primaryID, aeads: aeads}, nil
}

// PrimaryID returns the ID of the key used to wrap new DEKs.
func (k *Keyring) PrimaryID() string { return k.primary }

// Wrap encrypts dek with the primary key and returns the primary key's ID.
func (k *Keyring) Wrap(_ context.Context, dek, aad []byte) (string, []byte, error) {
	return k.primary, k.aeads[k.primary].Seal(nil, nil, dek, aad), nil
}

// Unwrap decrypts a DEK wrapped by the key kekID, which must be in the ring.
func (k *Keyring) Unwrap(_ context.Context, kekID string, wrapped, aad []byte) ([]byte, error) {
	aead, ok := k.aeads[kekID]
	if !ok {
		return nil, fmt.Errorf("secstore: unknown kek %q", kekID)
	}
	return aead.Open(nil, nil, wrapped, aad)
}

// GenerateKey returns a fresh random 256-bit key, suitable as a KEK.
func GenerateKey() []byte {
	key := make([]byte, KeySize)
	rand.Read(key)
	return key
}

// newAEAD returns AES-256-GCM with random 96-bit nonces prepended to the
// ciphertext, so Seal and Open take a nil nonce.
func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
