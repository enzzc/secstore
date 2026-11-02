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

	sl, err := seal(ctx, kr, loc{42, "db-password", 1}, msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sl.ciphertext, msg) {
		t.Fatal("plaintext visible in ciphertext")
	}
	got, err := open(ctx, kr, loc{42, "db-password", 1}, sl)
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
	sl, err := seal(ctx, kr, loc{42, "db-password", 1}, []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []loc{
		{43, "db-password", 1},
		{-42, "db-password", 1},
		{42, "api-token", 1},
		{42, "db-password", 2},
		{42, "db-password", 0},
	} {
		if _, err := open(ctx, kr, l, sl); err == nil {
			t.Errorf("open(%+v) succeeded", l)
		}
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	sl, err := seal(ctx, kr, loc{42, "k", 1}, []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	bad := sl
	bad.ciphertext = bytes.Clone(sl.ciphertext)
	bad.ciphertext[len(bad.ciphertext)-1] ^= 1
	if _, err := open(ctx, kr, loc{42, "k", 1}, bad); err == nil {
		t.Error("tampered ciphertext accepted")
	}
	bad = sl
	bad.dekWrapped = bytes.Clone(sl.dekWrapped)
	bad.dekWrapped[0] ^= 1
	if _, err := open(ctx, kr, loc{42, "k", 1}, bad); err == nil {
		t.Error("tampered dek accepted")
	}
	bad = sl
	bad.format = 1
	if _, err := open(ctx, kr, loc{42, "k", 1}, bad); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestAADBindsFormat(t *testing.T) {
	l := loc{42, "k", 1}
	if bytes.Equal(aad(1, purposeData, l), aad(2, purposeData, l)) {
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
