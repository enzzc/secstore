package secstore

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// formatV1 is AES-256-GCM for both layers, random nonces prepended to each
// ciphertext, and the AAD layout below. Bump it for any change to either,
// and keep the old version readable until every row has been migrated.
const formatV1 int16 = 1

const currentFormat = formatV1

const (
	purposeData = "data"
	purposeDEK  = "dek"
)

// aad binds a ciphertext to its envelope format, its purpose and its
// location (org and key name). Strings are length-prefixed so the encoding
// is unambiguous. Binding the key name means rows can't be swapped between
// keys of the same org without failing authentication; binding the format
// means editing the format column can't downgrade how a row is read.
func aad(format int16, purpose string, orgID int64, key string) []byte {
	b := appendString(nil, "secstore")
	b = binary.BigEndian.AppendUint16(b, uint16(format))
	b = appendString(b, purpose)
	b = binary.BigEndian.AppendUint64(b, uint64(orgID))
	return appendString(b, key)
}

func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

type sealed struct {
	format     int16
	kekID      string
	dekWrapped []byte
	ciphertext []byte
}

func seal(ctx context.Context, kw KeyWrapper, orgID int64, key string, plaintext []byte) (sealed, error) {
	dek := make([]byte, KeySize)
	rand.Read(dek)
	defer clear(dek)

	aead, err := newAEAD(dek)
	if err != nil {
		return sealed{}, err
	}
	ciphertext := aead.Seal(nil, nil, plaintext, aad(currentFormat, purposeData, orgID, key))

	kekID, wrapped, err := kw.Wrap(ctx, dek, aad(currentFormat, purposeDEK, orgID, key))
	if err != nil {
		return sealed{}, fmt.Errorf("secstore: wrap dek: %w", err)
	}
	return sealed{format: currentFormat, kekID: kekID, dekWrapped: wrapped, ciphertext: ciphertext}, nil
}

func open(ctx context.Context, kw KeyWrapper, orgID int64, key string, s sealed) ([]byte, error) {
	if s.format != formatV1 {
		return nil, fmt.Errorf("secstore: unsupported format %d", s.format)
	}
	dek, err := kw.Unwrap(ctx, s.kekID, s.dekWrapped, aad(s.format, purposeDEK, orgID, key))
	if err != nil {
		return nil, fmt.Errorf("secstore: unwrap dek: %w", err)
	}
	defer clear(dek)

	aead, err := newAEAD(dek)
	if err != nil {
		return nil, fmt.Errorf("secstore: unwrapped dek: %w", err)
	}
	plaintext, err := aead.Open(nil, nil, s.ciphertext, aad(s.format, purposeData, orgID, key))
	if err != nil {
		return nil, fmt.Errorf("secstore: decrypt: %w", err)
	}
	return plaintext, nil
}
