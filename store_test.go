package secstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
)

// testDB connects to SECSTORE_TEST_DATABASE_URL and runs the test inside a
// transaction that is rolled back afterwards.
func testDB(t *testing.T) pgx.Tx {
	t.Helper()
	url := os.Getenv("SECSTORE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SECSTORE_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	if _, err := tx.Exec(ctx, Schema); err != nil {
		t.Fatal(err)
	}
	return tx
}

func TestStore(t *testing.T) {
	ctx := context.Background()
	s := New(testDB(t), testKeyring(t))

	if _, err := s.Get(ctx, 42, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on empty store: %v", err)
	}
	if err := s.Put(ctx, 42, "k", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, 43, "k", []byte("other org")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, 42, "k", []byte("v2")); err != nil {
		t.Fatal(err)
	}

	got, err := s.Get(ctx, 42, "k")
	if err != nil || string(got) != "v2" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	got, err = s.Get(ctx, 43, "k")
	if err != nil || string(got) != "other org" {
		t.Fatalf("Get other org = %q, %v", got, err)
	}

	if err := s.Delete(ctx, 42, "k"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, 42, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete: %v", err)
	}
	if _, err := s.Get(ctx, 43, "k"); err != nil {
		t.Fatalf("delete leaked across orgs: %v", err)
	}
}

func TestCreate(t *testing.T) {
	ctx := context.Background()
	s := New(testDB(t), testKeyring(t))

	if err := s.Create(ctx, 42, "k", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, 42, "k", []byte("v2")); !errors.Is(err, ErrExists) {
		t.Fatalf("second Create: %v", err)
	}
	got, err := s.Get(ctx, 42, "k")
	if err != nil || string(got) != "v1" {
		t.Fatalf("Get after failed Create = %q, %v", got, err)
	}
	// Same key in another org is a different secret.
	if err := s.Create(ctx, 43, "k", []byte("other org")); err != nil {
		t.Fatal(err)
	}
}

func TestStoreRejectsSwappedRows(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	s := New(db, testKeyring(t))

	if err := s.Put(ctx, 42, "a", []byte("secret a")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, 42, "b", []byte("secret b")); err != nil {
		t.Fatal(err)
	}
	// Someone with DB write access copies a's encrypted blobs onto b.
	if _, err := db.Exec(ctx, `
		update secstore_secrets dst
		set dek_wrapped = src.dek_wrapped, ciphertext = src.ciphertext
		from secstore_secrets src
		where src.org_id = 42 and src.k = 'a' and dst.org_id = 42 and dst.k = 'b'`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(ctx, 42, "b"); err == nil {
		t.Fatalf("swapped row decrypted to %q", got)
	}

	// Rewriting the format column must not change how a row is read.
	if _, err := db.Exec(ctx, `update secstore_secrets set format = 2 where org_id = 42 and k = 'a'`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(ctx, 42, "a"); err == nil {
		t.Fatalf("row with edited format decrypted to %q", got)
	}
}

func TestRewrapAll(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	k1, k2 := GenerateKey(), GenerateKey()

	old, err := NewKeyring("k1", map[string][]byte{"k1": k1})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, old)
	// More than one batch, spread over orgs so paging crosses org boundaries.
	const n = 250
	for i := range n {
		if err := s.Put(ctx, int64(i%3), fmt.Sprintf("key-%03d", i), []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	before, err := s.Get(ctx, 0, "key-000")
	if err != nil {
		t.Fatal(err)
	}

	rotated, err := NewKeyring("k2", map[string][]byte{"k1": k1, "k2": k2})
	if err != nil {
		t.Fatal(err)
	}
	s = New(db, rotated)
	got, err := s.RewrapAll(ctx, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if got != n {
		t.Fatalf("rewrapped %d, want %d", got, n)
	}

	// k1 is gone: everything must still decrypt with k2 alone.
	s = New(db, mustKeyring(t, "k2", map[string][]byte{"k2": k2}))
	after, err := s.Get(ctx, 0, "key-000")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("got %v after rewrap, want %v", after, before)
	}
	var left int
	if err := db.QueryRow(ctx, `select count(*) from secstore_secrets where kek_id = 'k1'`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("%d rows still on k1", left)
	}
}

func mustKeyring(t *testing.T, primary string, keys map[string][]byte) *Keyring {
	t.Helper()
	kr, err := NewKeyring(primary, keys)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

// Concurrent first-time Migrate calls race on catalog inserts even with
// "if not exists"; none of them may fail.
func TestMigrateConcurrent(t *testing.T) {
	url := os.Getenv("SECSTORE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SECSTORE_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(ctx) })

	for round := range 20 {
		migrateRound(ctx, t, admin, url, round)
	}
}

// migrateRound runs Migrate from n connections at once against a fresh
// schema.
func migrateRound(ctx context.Context, t *testing.T, admin *pgx.Conn, url string, round int) {
	t.Helper()
	const n = 32
	schema := fmt.Sprintf("secstore_migrate_test_%d", round)
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, "drop schema "+schema+" cascade") })

	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = schema
	conns := make([]*pgx.Conn, n)
	for i := range conns {
		if conns[i], err = pgx.ConnectConfig(ctx, cfg.Copy()); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conns[i].Close(ctx) }()
	}

	var wg sync.WaitGroup
	errs := make([]error, n)
	for i, c := range conns {
		wg.Go(func() { errs[i] = New(c, nil).Migrate(ctx) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}
