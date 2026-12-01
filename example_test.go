package secstore_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"

	"github.com/enzzc/secstore"
	"github.com/jackc/pgx/v5"
)

// kekID names a KEK by a short hash of it: no registry, and it reveals
// nothing of the key.
func kekID(kek []byte) string {
	sum := sha256.Sum256(kek)
	return "kek-" + hex.EncodeToString(sum[:6])
}

func Example() {
	ctx := context.Background()
	pool, err := pgx.Connect(ctx, os.Getenv("DATABASE_URL")) // or a *pgxpool.Pool
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = pool.Close(ctx) }()

	kek := secstore.GenerateKey() // in real life: from a secret file, or decrypted by a KMS
	ring, err := secstore.NewKeyring(kekID(kek), map[string][]byte{kekID(kek): kek})
	if err != nil {
		log.Fatal(err)
	}
	store := secstore.New(pool, ring)
	if err := store.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	const org = 42
	if _, err := store.Put(ctx, org, "stripe/api-key", []byte("sk_live_123")); err != nil {
		log.Fatal(err)
	}
	s, err := store.Get(ctx, org, "stripe/api-key")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(s.Version, string(s.Value))
}

// Rotating the KEK: add the new one, make it primary, re-wrap the DEKs
// still under the old one, then drop it.
func ExampleStore_RewrapAll() {
	ctx := context.Background()
	pool, err := pgx.Connect(ctx, os.Getenv("DATABASE_URL")) // or a *pgxpool.Pool
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = pool.Close(ctx) }()
	oldKEK, newKEK := secstore.GenerateKey(), secstore.GenerateKey()
	oldID, newID := kekID(oldKEK), kekID(newKEK)

	// Before: everything is wrapped with the old KEK.
	ring, _ := secstore.NewKeyring(oldID, map[string][]byte{oldID: oldKEK})
	store := secstore.New(pool, ring)
	if err := store.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	if _, err := store.Put(ctx, 7, "github/token", []byte("ghp_123")); err != nil {
		log.Fatal(err)
	}

	// Both KEKs, the new one primary: new secrets use it, old ones read.
	ring, err = secstore.NewKeyring(newID, map[string][]byte{oldID: oldKEK, newID: newKEK})
	if err != nil {
		log.Fatal(err)
	}
	store = secstore.New(pool, ring)

	// Re-wrap what the old KEK still wraps (only the DEKs are re-encrypted).
	if _, err := store.RewrapAll(ctx, oldID); err != nil {
		log.Fatal(err)
	}

	// No row needs the old KEK any more: drop it.
	ring, _ = secstore.NewKeyring(newID, map[string][]byte{newID: newKEK})
	s, err := secstore.New(pool, ring).Get(ctx, 7, "github/token")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(s.Value))
}

// A write and its prune in one transaction: the old versions of a token
// refreshed often never pile up.
func ExampleStore_WithDB() {
	ctx := context.Background()
	pool, err := pgx.Connect(ctx, os.Getenv("DATABASE_URL")) // or a *pgxpool.Pool
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = pool.Close(ctx) }()
	kek := secstore.GenerateKey()
	ring, _ := secstore.NewKeyring(kekID(kek), map[string][]byte{kekID(kek): kek})
	store := secstore.New(pool, ring)
	if err := store.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	for _, token := range []string{"t1", "t2", "t3"} {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			s := store.WithDB(tx)
			if _, err := s.Put(ctx, 7, "oauth/github", []byte(token)); err != nil {
				return err
			}
			_, err := s.Prune(ctx, 7, "oauth/github", 1)
			return err
		})
		if err != nil {
			log.Fatal(err)
		}
	}
	versions, err := store.Versions(ctx, 7, "oauth/github")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(versions), versions[0].Version)
}
