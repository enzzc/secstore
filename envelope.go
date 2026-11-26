package secstore

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// formatV2 is AES-256-GCM for both layers, random nonces prepended to each
// ciphertext, and the AAD layout below. Bump it for any change to either,
// and keep the old version readable until every row has been migrated.
//
// formatV1 had no version in the AAD. It predates versioned secrets and was
// never deployed, so it is not readable.
const formatV2 int16 = 2

const currentFormat = formatV2

const (
	purposeData = "data"
	purposeDEK  = "dek"
)

// loc is where a ciphertext lives: one version of one key of one org.
type loc struct {
	orgID   int64
	key     string
	version int
}

// aad binds a ciphertext to its envelope format, its purpose and its
// location. Strings are length-prefixed so the encoding is unambiguous.
// Binding the key name means rows can't be swapped between keys of the same
// org, and binding the version means an old version's blobs can't be copied
// into a newer version's row, without failing authentication. Binding the
// format means editing the format column can't downgrade how a row is read.
//
// This does not prevent rollback: deleting the newest rows, or restoring a
// saved row after Delete reset the numbering, still decrypts. See the
// package documentation.
func aad(format int16, purpose string, l loc) []byte {
	b := appendString(nil, "secstore")
	b = binary.BigEndian.AppendUint16(b, uint16(format))
	b = appendString(b, purpose)
	b = binary.BigEndian.AppendUint64(b, uint64(l.orgID))
	b = appendString(b, l.key)
	return binary.BigEndian.AppendUint32(b, uint32(l.version))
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

func seal(ctx context.Context, kw KeyWrapper, l loc, plaintext []byte) (sealed, error) {
	dek := make([]byte, KeySize)
	rand.Read(dek)
	defer clear(dek)

	aead, err := newAEAD(dek)
	if err != nil {
		return sealed{}, err
	}
	ciphertext := aead.Seal(nil, nil, plaintext, aad(currentFormat, purposeData, l))

	kekID, wrapped, err := kw.Wrap(ctx, dek, aad(currentFormat, purposeDEK, l))
	if err != nil {
		return sealed{}, fmt.Errorf("secstore: wrap dek: %w", err)
	}
	return sealed{format: currentFormat, kekID: kekID, dekWrapped: wrapped, ciphertext: ciphertext}, nil
}

func open(ctx context.Context, kw KeyWrapper, l loc, s sealed) ([]byte, error) {
	if s.format != formatV2 {
		return nil, fmt.Errorf("secstore: unsupported format %d", s.format)
	}
	dek, err := kw.Unwrap(ctx, s.kekID, s.dekWrapped, aad(s.format, purposeDEK, l))
	if err != nil {
		return nil, fmt.Errorf("secstore: unwrap dek: %w", err)
	}
	defer clear(dek)

	aead, err := newAEAD(dek)
	if err != nil {
		return nil, fmt.Errorf("secstore: unwrapped dek: %w", err)
	}
	plaintext, err := aead.Open(nil, nil, s.ciphertext, aad(s.format, purposeData, l))
	if err != nil {
		return nil, fmt.Errorf("secstore: decrypt: %w", err)
	}
	return plaintext, nil
}
