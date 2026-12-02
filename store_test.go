package secstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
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
	mustPut(t, s, 42, "k", "v1", 1)
	mustPut(t, s, 43, "k", "other org", 1)
	mustPut(t, s, 42, "k", "v2", 2)

	got, err := s.Get(ctx, 42, "k")
	if err != nil || string(got.Value) != "v2" || got.Version != 2 {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	got, err = s.Get(ctx, 43, "k")
	if err != nil || string(got.Value) != "other org" || got.Version != 1 {
		t.Fatalf("Get other org = %+v, %v", got, err)
	}

	if err := s.Delete(ctx, 42, "k"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, 42, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete: %v", err)
	}
	if _, err := s.GetVersion(ctx, 42, "k", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete left version 1: %v", err)
	}
	if _, err := s.Get(ctx, 43, "k"); err != nil {
		t.Fatalf("delete leaked across orgs: %v", err)
	}
	// Numbering starts over once a secret is gone.
	mustPut(t, s, 42, "k", "v1 again", 1)
}

func TestVersions(t *testing.T) {
	ctx := context.Background()
	s := New(testDB(t), testKeyring(t))

	for i, v := range []string{"a", "b", "c"} {
		mustPut(t, s, 42, "k", v, i+1)
	}
	for i, want := range []string{"a", "b", "c"} {
		got, err := s.GetVersion(ctx, 42, "k", i+1)
		if err != nil || string(got.Value) != want || got.Version != i+1 {
			t.Errorf("GetVersion(%d) = %+v, %v", i+1, got, err)
		}
	}
	for _, v := range []int{0, -1, 4} {
		if _, err := s.GetVersion(ctx, 42, "k", v); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetVersion(%d): %v", v, err)
		}
	}

	vs, err := s.Versions(ctx, 42, "k")
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 3 || vs[0].Version != 1 || vs[2].Version != 3 {
		t.Fatalf("Versions = %+v", vs)
	}
	if _, err := s.Versions(ctx, 42, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Versions of missing key: %v", err)
	}

	if err := s.Create(ctx, 42, "k", []byte("x")); !errors.Is(err, ErrExists) {
		t.Fatalf("Create on versioned key: %v", err)
	}
}

func TestPrune(t *testing.T) {
	ctx := context.Background()
	s := New(testDB(t), testKeyring(t))

	if _, err := s.Prune(ctx, 42, "k", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Prune of a missing secret: %v", err)
	}
	for i, v := range []string{"a", "b", "c", "d", "e"} {
		mustPut(t, s, 42, "k", v, i+1)
	}
	mustPut(t, s, 43, "k", "other org", 1)
	mustPut(t, s, 42, "other", "other key", 1)

	for _, keep := range []int{0, -1} {
		if _, err := s.Prune(ctx, 42, "k", keep); !errors.Is(err, ErrKeep) {
			t.Fatalf("Prune(keep=%d): %v", keep, err)
		}
	}
	if n, err := s.Prune(ctx, 42, "k", 5); err != nil || n != 0 {
		t.Fatalf("Prune keeping every version = %d, %v", n, err)
	}
	if n, err := s.Prune(ctx, 42, "k", 2); err != nil || n != 3 {
		t.Fatalf("Prune(keep=2) = %d, %v; want 3 deleted", n, err)
	}
	vs, err := s.Versions(ctx, 42, "k")
	if err != nil || len(vs) != 2 || vs[0].Version != 4 || vs[1].Version != 5 {
		t.Fatalf("Versions after Prune = %+v, %v", vs, err)
	}
	if got, err := s.Get(ctx, 42, "k"); err != nil || string(got.Value) != "e" {
		t.Fatalf("Get after Prune = %+v, %v", got, err)
	}
	// Numbering goes on from the latest version, never back to 1.
	mustPut(t, s, 42, "k", "f", 6)
	if n, err := s.Prune(ctx, 42, "k", 1); err != nil || n != 2 {
		t.Fatalf("Prune(keep=1) = %d, %v; want 2 deleted", n, err)
	}
	if vs, _ := s.Versions(ctx, 42, "k"); len(vs) != 1 || vs[0].Version != 6 {
		t.Fatalf("Versions after Prune(keep=1) = %+v", vs)
	}
	// Other orgs and keys are untouched.
	if got, err := s.Get(ctx, 43, "k"); err != nil || string(got.Value) != "other org" {
		t.Fatalf("other org after Prune: %+v, %v", got, err)
	}
	if got, err := s.Get(ctx, 42, "other"); err != nil || string(got.Value) != "other key" {
		t.Fatalf("other key after Prune: %+v, %v", got, err)
	}
}

func TestPutConcurrent(t *testing.T) {
	ctx := context.Background()
	url := os.Getenv("SECSTORE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SECSTORE_TEST_DATABASE_URL not set")
	}
	// Concurrent writers need separate connections outside the test
	// transaction, so work in a throwaway schema.
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(ctx) })
	const schema = "secstore_put_test"
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, "drop schema "+schema+" cascade") })
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = schema

	kr := testKeyring(t)
	const n = 8
	stores := make([]*Store, n)
	for i := range stores {
		c, err := pgx.ConnectConfig(ctx, cfg.Copy())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close(ctx) })
		stores[i] = New(c, kr)
	}
	if err := stores[0].Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	versions := make([]int, n)
	errs := make([]error, n)
	for i, s := range stores {
		wg.Go(func() { versions[i], errs[i] = s.Put(ctx, 42, "k", []byte{byte(i)}) })
	}
	wg.Wait()
	seen := make(map[int]bool)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("Put %d: %v", i, err)
		}
		seen[versions[i]] = true
	}
	if len(seen) != n {
		t.Fatalf("versions %v are not distinct", versions)
	}
	for v := range seen {
		got, err := stores[0].GetVersion(ctx, 42, "k", v)
		if err != nil || got.Value[0] != byte(slices.Index(versions, v)) {
			t.Errorf("GetVersion(%d) = %+v, %v", v, got, err)
		}
	}
}

func TestList(t *testing.T) {
	ctx := context.Background()
	s := New(testDB(t), testKeyring(t))

	if infos, err := s.List(ctx, 42, "", 0); err != nil || len(infos) != 0 {
		t.Fatalf("List on empty store = %+v, %v", infos, err)
	}
	for _, k := range []string{"c", "a", "b", "d", "e"} {
		mustPut(t, s, 42, k, "v", 1)
	}
	mustPut(t, s, 42, "b", "v", 2)
	mustPut(t, s, 43, "other", "v", 1)

	var keys []string
	after := ""
	for {
		infos, err := s.List(ctx, 42, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range infos {
			keys = append(keys, in.Key)
			if in.Key == "b" && in.Version != 2 {
				t.Errorf("b: version %d, want 2", in.Version)
			}
			if in.UpdatedAt.Before(in.CreatedAt) {
				t.Errorf("%s: updated %v before created %v", in.Key, in.UpdatedAt, in.CreatedAt)
			}
		}
		if len(infos) < 2 {
			break
		}
		after = infos[len(infos)-1].Key
	}
	if !slices.Equal(keys, []string{"a", "b", "c", "d", "e"}) {
		t.Fatalf("listed %v", keys)
	}
}

func mustPut(t *testing.T, s *Store, orgID int64, key, value string, wantVersion int) {
	t.Helper()
	v, err := s.Put(context.Background(), orgID, key, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	if v != wantVersion {
		t.Fatalf("Put(%d, %q) = version %d, want %d", orgID, key, v, wantVersion)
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
	if err != nil || string(got.Value) != "v1" {
		t.Fatalf("Get after failed Create = %q, %v", got.Value, err)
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

	mustPut(t, s, 42, "a", "secret a", 1)
	mustPut(t, s, 42, "b", "secret b", 1)
	// Someone with DB write access copies a's encrypted blobs onto b.
	if _, err := db.Exec(ctx, `
		update secstore_secrets dst
		set dek_wrapped = src.dek_wrapped, ciphertext = src.ciphertext
		from secstore_secrets src
		where src.org_id = 42 and src.k = 'a' and dst.org_id = 42 and dst.k = 'b'`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(ctx, 42, "b"); err == nil {
		t.Fatalf("swapped row decrypted to %q", got.Value)
	}

	// Copying version 1's blobs into version 2's row must fail. (Deleting
	// version 2 outright is a rollback secstore can't detect; see the
	// package documentation.)
	mustPut(t, s, 42, "c", "old password", 1)
	mustPut(t, s, 42, "c", "new password", 2)
	if _, err := db.Exec(ctx, `
		update secstore_secrets dst
		set dek_wrapped = src.dek_wrapped, ciphertext = src.ciphertext
		from secstore_secrets src
		where src.org_id = 42 and src.k = 'c' and src.version = 1
		  and dst.org_id = 42 and dst.k = 'c' and dst.version = 2`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(ctx, 42, "c"); err == nil {
		t.Fatalf("rolled-back row decrypted to %q", got.Value)
	}

	// Rewriting the format column must not change how a row is read.
	if _, err := db.Exec(ctx, `update secstore_secrets set format = 1 where org_id = 42 and k = 'a'`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(ctx, 42, "a"); err == nil {
		t.Fatalf("row with edited format decrypted to %q", got.Value)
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
		if _, err := s.Put(ctx, int64(i%3), fmt.Sprintf("key-%03d", i), []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	// A second version of one key, so rewrapping pages across versions too.
	mustPut(t, s, 0, "key-000", "v2", 2)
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
	if got != n+1 {
		t.Fatalf("rewrapped %d, want %d", got, n+1)
	}

	// k1 is gone: everything must still decrypt with k2 alone.
	s = New(db, mustKeyring(t, "k2", map[string][]byte{"k2": k2}))
	after, err := s.Get(ctx, 0, "key-000")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before.Value, after.Value) {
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
