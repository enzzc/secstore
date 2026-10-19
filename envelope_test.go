package secstore

import (
	"bytes"
	"context"
	"testing"
)

func testKeyring(t *testing.T) *Keyring {
	t.Helper()
	kr, err := NewKeyring("k1", map[string][]byte{"k1": GenerateKey()})
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func TestSealOpen(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	msg := []byte("hunter2")

	sl, err := seal(ctx, kr, 42, "db-password", msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sl.ciphertext, msg) {
		t.Fatal("plaintext visible in ciphertext")
	}
	got, err := open(ctx, kr, 42, "db-password", sl)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
}

func TestOpenRejectsWrongContext(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	sl, err := seal(ctx, kr, 42, "db-password", []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		orgID int64
		key   string
	}{
		{43, "db-password"},
		{-42, "db-password"},
		{42, "api-token"},
	} {
		if _, err := open(ctx, kr, tc.orgID, tc.key, sl); err == nil {
			t.Errorf("open(%d, %q) succeeded", tc.orgID, tc.key)
		}
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	sl, err := seal(ctx, kr, 42, "k", []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	bad := sl
	bad.ciphertext = bytes.Clone(sl.ciphertext)
	bad.ciphertext[len(bad.ciphertext)-1] ^= 1
	if _, err := open(ctx, kr, 42, "k", bad); err == nil {
		t.Error("tampered ciphertext accepted")
	}
	bad = sl
	bad.dekWrapped = bytes.Clone(sl.dekWrapped)
	bad.dekWrapped[0] ^= 1
	if _, err := open(ctx, kr, 42, "k", bad); err == nil {
		t.Error("tampered dek accepted")
	}
	bad = sl
	bad.format = 2
	if _, err := open(ctx, kr, 42, "k", bad); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestAADBindsFormat(t *testing.T) {
	if bytes.Equal(aad(1, purposeData, 42, "k"), aad(2, purposeData, 42, "k")) {
		t.Fatal("format not part of AAD")
	}
}

func TestNewKeyringValidation(t *testing.T) {
	if _, err := NewKeyring("missing", map[string][]byte{"k1": GenerateKey()}); err == nil {
		t.Error("accepted missing primary")
	}
	if _, err := NewKeyring("k1", map[string][]byte{"k1": make([]byte, 16)}); err == nil {
		t.Error("accepted 128-bit key")
	}
}
