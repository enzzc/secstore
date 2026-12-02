# secstore

A small envelope-encrypted secret store on PostgreSQL, for Go.

- **Envelope encryption.** Every version of every secret gets its own random
  AES-256-GCM data key (DEK). A key encryption key (KEK) wraps the DEK, and
  the wrapped DEK is stored next to the ciphertext. Secret values never reach
  Postgres in the clear (key names and other metadata do; see
  [Threat model](#threat-model)).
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

To replace a leaked value, `Put` the new one and then `Prune(…, 1)`, rather
than `Delete` and `Put` again: `Delete` restarts numbering at version 1,
which lets someone with database write access swap a saved copy of the old
version 1 back in (see [Threat model](#threat-model)).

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
names it without a registry. Only do this with random keys such as those
from `GenerateKey`: the ID is stored in every row, and for a key derived from
a password or other guessable input it would let anyone who reads the
database check guesses offline. A date (`"kek-2026-12"`) works just as well.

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
	keyID  string          // the KMS key (ARN or alias) new DEKs are wrapped with
	known  map[string]bool // key ARNs allowed to unwrap, current and past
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
	// Store the key ARN KMS actually used, not w.keyID: if that is an alias,
	// rows would stop decrypting once the alias points to another key.
	return *out.KeyId, out.CiphertextBlob, nil
}

func (w kmsWrapper) Unwrap(ctx context.Context, kekID string, wrapped, aad []byte) ([]byte, error) {
	// kekID comes from the database: only pass on key ARNs you expect.
	if !w.known[kekID] {
		return nil, fmt.Errorf("unknown kek %q", kekID)
	}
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
Note that KMS logs the encryption context in CloudTrail, so org IDs and key
names end up there.

## Threat model

**Protected:** secret values. Someone who can read the database or its
backups, but has no KEK, learns nothing about them. Someone who can write to
it can't move a row to another org, key or version, or edit one, without
decryption failing.

**Not protected:**

- **Metadata.** Org IDs, key names, version numbers, timestamps, KEK IDs and
  the length of every value are stored in the clear. Don't put anything
  sensitive in key names.
- **Rollback by a database writer.** Deleting the newest rows makes `Get`
  return an older version; restoring rows saved earlier brings old values
  back. If you need to detect that, keep the version you expect outside the
  database and check `Secret.Version`, or read with `GetVersion`.
- **Secure erasure.** `Delete` and `Prune` remove rows, but old ciphertexts
  can remain in WAL, backups and dead tuples, and stay decryptable while the
  KEK that wrapped them exists.
- **A compromised application.** The process holding the KEKs can decrypt
  everything.

The package documentation has the details. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## License

MIT
