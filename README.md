# secstore

A small envelope-encrypted secret store on PostgreSQL, for Go.

- **Envelope encryption.** Every version of every secret gets its own random
  AES-256-GCM data key (DEK). A key encryption key (KEK) wraps the DEK, and
  the wrapped DEK is stored next to the ciphertext. Postgres only ever sees
  ciphertext.
- **Versioned.** Every write adds an immutable version; reads return the
  latest unless you ask for one. `Prune` drops old versions.
- **Scoped by org.** Secrets live under `(org ID, key)`. The org, key,
  version and format are bound into the AEAD's additional data, so a row
  copied to another org, key or version fails to decrypt.
- **Key rotation without re-encrypting.** A `Keyring` holds several KEKs; each
  row records which one wrapped its DEK. Rotating re-wraps the small DEKs
  (`RewrapAll`), never the secrets themselves.
- **Pluggable KEKs.** `Keyring` keeps KEKs in memory; anything else (a KMS, an
  HSM, Vault transit) fits behind the two-method `KeyWrapper` interface.
- Runs on a `*pgxpool.Pool`, a `*pgx.Conn` or inside your `pgx.Tx`.

```sh
go get github.com/enzzc/secstore
```

## Quick start

```go
pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
if err != nil {
	return err
}

// The KEK: 32 bytes your application keeps secret (see "Where the KEK
// comes from"). The ID is stored with every row it wraps.
ring, err := secstore.NewKeyring("kek-2026-12", map[string][]byte{
	"kek-2026-12": kek,
})
if err != nil {
	return err
}

store := secstore.New(pool, ring)
if err := store.Migrate(ctx); err != nil { // creates secstore_secrets if needed
	return err
}

const org = 42
version, err := store.Put(ctx, org, "stripe/api-key", []byte("sk_live_…"))
if err != nil {
	return err
}

s, err := store.Get(ctx, org, "stripe/api-key") // secstore.ErrNotFound if there is none
if err != nil {
	return err
}
fmt.Println(s.Version == version, string(s.Value))
```

`Migrate` is safe to call from several processes starting at once. If you
use a migration tool, copy `schema.sql` instead (`secstore.Schema` holds the
same text), and add a foreign key from `org_id` to your orgs table, with
`on delete cascade`, so deleting an org deletes its secrets.

## Versions, listing, deleting

```go
// Put adds a version; Create refuses to overwrite.
if err := store.Create(ctx, org, "github/token", token); errors.Is(err, secstore.ErrExists) {
	// already there
}

old, err := store.GetVersion(ctx, org, "stripe/api-key", 1)

versions, err := store.Versions(ctx, org, "stripe/api-key") // oldest first, no decryption

// Page through an org's secrets, in key order, without decrypting them.
for after := ""; ; {
	page, err := store.List(ctx, org, after, 100)
	if err != nil {
		return err
	}
	for _, info := range page {
		fmt.Println(info.Key, info.Version, info.UpdatedAt)
	}
	if len(page) < 100 {
		break
	}
	after = page[len(page)-1].Key
}

// Keep only the latest version of a value rewritten often (an OAuth token).
deleted, err := store.Prune(ctx, org, "oauth/github", 1)

err = store.Delete(ctx, org, "stripe/api-key") // every version
```

`WithDB` runs a store inside your transaction, for example to make a write
and its prune atomic, or to write a secret with the row that uses it:

```go
err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
	s := store.WithDB(tx)
	if _, err := s.Put(ctx, org, "oauth/github", refreshed); err != nil {
		return err
	}
	_, err := s.Prune(ctx, org, "oauth/github", 1)
	return err
})
```

## Rotating the KEK

A `Keyring` is a keyset: several KEKs by ID, one of them primary. New DEKs
are wrapped with the primary; any KEK in the ring unwraps, and each row's
`kek_id` says which one it needs. Rotating is four steps:

```go
// 1. Add the new KEK, still with the old one as primary.
ring, err := secstore.NewKeyring("kek-2026-12", map[string][]byte{
	"kek-2026-12": oldKEK,
	"kek-2027-06": newKEK,
})

// 2. Make the new KEK the primary: new secrets use it, old ones still read.
ring, err = secstore.NewKeyring("kek-2027-06", map[string][]byte{
	"kek-2026-12": oldKEK,
	"kek-2027-06": newKEK,
})
store := secstore.New(pool, ring)

// 3. Re-wrap every DEK still under the old KEK with the primary. Only the
//    32-byte DEKs are re-encrypted, one row update per version, and it is
//    safe beside readers and writers.
n, err := store.RewrapAll(ctx, "kek-2026-12")
log.Printf("re-wrapped %d secret versions", n)

// 4. Once no row references the old KEK, drop it from the ring.
ring, err = secstore.NewKeyring("kek-2027-06", map[string][]byte{
	"kek-2027-06": newKEK,
})
```

To check that step 4 is safe:

```sql
select kek_id, count(*) from secstore_secrets group by kek_id;
```

**Several processes on one database?** Every process must be able to read
the new KEK before any makes it the primary. Otherwise a process still on
the old ring can't unwrap what the others write. So roll out step 1
everywhere, then step 2 everywhere, then run step 3 once, then roll out
step 4. With a single process, steps 1 and 2 can be one deploy.

`RewrapAll` can be interrupted and run again: what moved stays moved, and it
only touches rows still under the old KEK.

## Where the KEK comes from

secstore takes the KEK as bytes and leaves storing it to you. Common
choices, from simplest to strongest:

- an environment variable or a file only the service can read (a mounted
  Kubernetes or Docker secret, a systemd credential);
- the KEK (or a whole keyset) encrypted under a cloud KMS key and decrypted
  by the KMS once at startup, so the plain KEK exists only in memory and the
  KMS key never leaves the KMS.

A KEK ID that is a short hash of the key (`"kek-" + hex(sha256(kek)[:6])`)
names it without a registry and without revealing anything about it.

`secstore.GenerateKey()` returns a fresh random 32-byte key.

## Your own KeyWrapper

To wrap every DEK in a KMS or HSM instead of in process, implement
`KeyWrapper`. `aad` must be authenticated with the DEK: it binds the DEK
to its row.

```go
type KeyWrapper interface {
	Wrap(ctx context.Context, dek, aad []byte) (kekID string, wrapped []byte, err error)
	Unwrap(ctx context.Context, kekID string, wrapped, aad []byte) ([]byte, error)
}
```

For example, with AWS KMS (encryption context standing in for the AAD):

```go
type kmsWrapper struct {
	client *kms.Client
	keyID  string // the KMS key new DEKs are wrapped with
}

func (w kmsWrapper) Wrap(ctx context.Context, dek, aad []byte) (string, []byte, error) {
	out, err := w.client.Encrypt(ctx, &kms.EncryptInput{
		KeyId:             &w.keyID,
		Plaintext:         dek,
		EncryptionContext: map[string]string{"secstore": base64.StdEncoding.EncodeToString(aad)},
	})
	if err != nil {
		return "", nil, err
	}
	return w.keyID, out.CiphertextBlob, nil
}

func (w kmsWrapper) Unwrap(ctx context.Context, kekID string, wrapped, aad []byte) ([]byte, error) {
	out, err := w.client.Decrypt(ctx, &kms.DecryptInput{
		KeyId:             &kekID,
		CiphertextBlob:    wrapped,
		EncryptionContext: map[string]string{"secstore": base64.StdEncoding.EncodeToString(aad)},
	})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}
```

That makes one KMS call per read and write. If that's too many, keep the
KEKs in a `Keyring` and have the KMS decrypt them once at startup instead.

## License

MIT
