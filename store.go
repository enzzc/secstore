// Package secstore is a small envelope-encrypted secret store on top of
// PostgreSQL.
//
// Secrets are versioned: every write adds an immutable version, and every
// version gets its own random AES-256-GCM data encryption key (DEK).
// The DEK is wrapped by a key encryption key (KEK) provided by a KeyWrapper
// and stored next to the ciphertext.
//
// # Threat model
//
// Secret values and DEKs are encrypted before they reach Postgres, so
// someone who can read the database (or a backup of it) without access to
// the KEKs cannot recover them.
//
// Everything else in the table is stored in the clear: org IDs, key names,
// version numbers, timestamps, KEK IDs, and the length of every value
// (AES-GCM does not pad, so ciphertext length is plaintext length plus a
// fixed overhead). Don't put sensitive information in key names.
//
// Each ciphertext is authenticated together with its org, key and version,
// so someone who can write to the database cannot make a row decrypt under
// a different org, key or version, nor edit it undetected. They can still:
//
//   - delete rows, so that Get returns an older version or ErrNotFound;
//   - restore rows saved earlier. In particular, Delete followed by Put
//     starts numbering again at version 1, so a saved copy of the old
//     version 1 can be written back and will decrypt to the old value.
//
// In other words, secstore does not protect against rollback by a
// database writer. Callers that need that guarantee must keep state
// outside the database, for instance the latest version they expect, and
// check it with GetVersion or against Secret.Version.
package secstore

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrNotFound is returned when no secret (or no such version of it) exists
// for an org and key.
var ErrNotFound = errors.New("secstore: not found")

// ErrExists is returned by Create when a secret already exists for an org
// and key.
var ErrExists = errors.New("secstore: already exists")

// Schema creates the table used by Store. Store.Migrate runs it; projects
// with their own migration tool can copy schema.sql instead.
//
//go:embed schema.sql
var Schema string

// DB is satisfied by *pgx.Conn, *pgxpool.Pool and pgx.Tx, so a Store can
// run inside a caller's transaction.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Secret is one decrypted version of a secret.
type Secret struct {
	Version   int
	Value     []byte
	CreatedAt time.Time
}

// Info describes a secret without decrypting it.
type Info struct {
	Key       string
	Version   int       // latest version
	CreatedAt time.Time // when version 1 was stored
	UpdatedAt time.Time // when the latest version was stored
}

// VersionInfo describes one version of a secret without decrypting it.
type VersionInfo struct {
	Version   int
	CreatedAt time.Time
}

// Store reads and writes envelope-encrypted secrets, scoped by org. Every
// write stores a new immutable version; reads return the latest unless asked
// for a specific one.
type Store struct {
	db DB
	kw KeyWrapper
}

// New returns a Store that keeps secrets in db and wraps their DEKs with kw.
func New(db DB, kw KeyWrapper) *Store {
	return &Store{db: db, kw: kw}
}

// WithDB returns a copy of s using db, typically a pgx.Tx.
func (s *Store) WithDB(db DB) *Store {
	return &Store{db: db, kw: s.kw}
}

// Migrate creates the secrets table if it doesn't exist. It is safe to call
// from several processes starting at once.
func (s *Store) Migrate(ctx context.Context) error {
	// "if not exists" doesn't stop concurrent first runs from failing on
	// each other's catalog entries, so serialize them. The statements run as
	// one implicit transaction, which holds the lock until the schema is
	// committed; later callers then find the table and do nothing.
	_, err := s.db.Exec(ctx, migrateLock+Schema)
	return err
}

// migrateLock serializes Migrate calls. The key is arbitrary but fixed
// ("secstore" in ASCII).
const migrateLock = "select pg_advisory_xact_lock(8315161634535338597);\n"

// putAttempts bounds how many times Put retries after losing a race with a
// concurrent Put on the same key.
const putAttempts = 10

// Put encrypts plaintext and stores it as a new version of (orgID, key),
// keeping earlier versions. It returns the new version number, starting at 1.
func (s *Store) Put(ctx context.Context, orgID int64, key string, plaintext []byte) (int, error) {
	for range putAttempts {
		var latest int
		err := s.db.QueryRow(ctx, `
			select coalesce(max(version), 0)
			from secstore_secrets
			where org_id = $1 and k = $2`,
			orgID, key,
		).Scan(&latest)
		if err != nil {
			return 0, fmt.Errorf("secstore: put: %w", err)
		}
		// The version is bound into the AAD, so a lost race means sealing
		// again for the next number.
		l := loc{orgID: orgID, key: key, version: latest + 1}
		ok, err := s.insert(ctx, l, plaintext)
		if err != nil {
			return 0, fmt.Errorf("secstore: put: %w", err)
		}
		if ok {
			return l.version, nil
		}
	}
	return 0, fmt.Errorf("secstore: put %d/%q: too many concurrent writes", orgID, key)
}

// Create encrypts plaintext and stores it as version 1 of (orgID, key), or
// returns ErrExists if the secret already exists. Unlike Put, it never adds
// a version to an existing secret.
func (s *Store) Create(ctx context.Context, orgID int64, key string, plaintext []byte) error {
	ok, err := s.insert(ctx, loc{orgID: orgID, key: key, version: 1}, plaintext)
	if err != nil {
		return fmt.Errorf("secstore: create: %w", err)
	}
	if !ok {
		return ErrExists
	}
	return nil
}

// insert seals plaintext for l and stores it, reporting false if that
// version already exists.
func (s *Store) insert(ctx context.Context, l loc, plaintext []byte) (bool, error) {
	sl, err := seal(ctx, s.kw, l, plaintext)
	if err != nil {
		return false, err
	}
	tag, err := s.db.Exec(ctx, `
		insert into secstore_secrets (org_id, k, version, format, kek_id, dek_wrapped, ciphertext)
		values ($1, $2, $3, $4, $5, $6, $7)
		on conflict (org_id, k, version) do nothing`,
		l.orgID, l.key, l.version, sl.format, sl.kekID, sl.dekWrapped, sl.ciphertext,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// Get returns the latest version of the secret stored under (orgID, key),
// or ErrNotFound.
func (s *Store) Get(ctx context.Context, orgID int64, key string) (Secret, error) {
	return s.get(ctx, orgID, key, 0)
}

// GetVersion returns the given version of the secret stored under
// (orgID, key), or ErrNotFound.
func (s *Store) GetVersion(ctx context.Context, orgID int64, key string, version int) (Secret, error) {
	if version < 1 {
		return Secret{}, ErrNotFound
	}
	return s.get(ctx, orgID, key, version)
}

// get reads one version, or the latest one if version is 0.
func (s *Store) get(ctx context.Context, orgID int64, key string, version int) (Secret, error) {
	var sec Secret
	var sl sealed
	err := s.db.QueryRow(ctx, `
		select version, created_at, format, kek_id, dek_wrapped, ciphertext
		from secstore_secrets
		where org_id = $1 and k = $2 and ($3 = 0 or version = $3)
		order by version desc
		limit 1`,
		orgID, key, version,
	).Scan(&sec.Version, &sec.CreatedAt, &sl.format, &sl.kekID, &sl.dekWrapped, &sl.ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return Secret{}, ErrNotFound
	}
	if err != nil {
		return Secret{}, fmt.Errorf("secstore: get: %w", err)
	}
	sec.Value, err = open(ctx, s.kw, loc{orgID: orgID, key: key, version: sec.Version}, sl)
	if err != nil {
		return Secret{}, err
	}
	return sec, nil
}

// maxListLimit caps how many secrets List returns at once.
const maxListLimit = 1000

// List describes the org's secrets in key order, starting after the key
// after ("" for the first page). It returns at most limit entries; a limit
// of 0 or above maxListLimit means maxListLimit. Fewer than limit entries
// means there are no more.
func (s *Store) List(ctx context.Context, orgID int64, after string, limit int) ([]Info, error) {
	if limit <= 0 || limit > maxListLimit {
		limit = maxListLimit
	}
	rows, err := s.db.Query(ctx, `
		select k, max(version), min(created_at), max(created_at)
		from secstore_secrets
		where org_id = $1 and k > $2
		group by k
		order by k
		limit $3`,
		orgID, after, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("secstore: list: %w", err)
	}
	infos, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Info, error) {
		var in Info
		err := r.Scan(&in.Key, &in.Version, &in.CreatedAt, &in.UpdatedAt)
		return in, err
	})
	if err != nil {
		return nil, fmt.Errorf("secstore: list: %w", err)
	}
	return infos, nil
}

// Versions describes every version of the secret stored under
// (orgID, key), oldest first, or returns ErrNotFound.
func (s *Store) Versions(ctx context.Context, orgID int64, key string) ([]VersionInfo, error) {
	rows, err := s.db.Query(ctx, `
		select version, created_at
		from secstore_secrets
		where org_id = $1 and k = $2
		order by version`,
		orgID, key,
	)
	if err != nil {
		return nil, fmt.Errorf("secstore: versions: %w", err)
	}
	vs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (VersionInfo, error) {
		var v VersionInfo
		err := r.Scan(&v.Version, &v.CreatedAt)
		return v, err
	})
	if err != nil {
		return nil, fmt.Errorf("secstore: versions: %w", err)
	}
	if len(vs) == 0 {
		return nil, ErrNotFound
	}
	return vs, nil
}

// Delete removes every version of the secret stored under (orgID, key), or
// returns ErrNotFound.
func (s *Store) Delete(ctx context.Context, orgID int64, key string) error {
	tag, err := s.db.Exec(ctx,
		`delete from secstore_secrets where org_id = $1 and k = $2`,
		orgID, key,
	)
	if err != nil {
		return fmt.Errorf("secstore: delete: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ErrKeep is returned by Prune when asked to keep fewer than one version:
// Delete removes a secret entirely.
var ErrKeep = errors.New("secstore: prune must keep at least one version")

// Prune deletes all but the latest keep versions of the secret stored under
// (orgID, key), and returns how many it deleted, or ErrNotFound. The latest
// version always stays, so version numbers keep rising after a prune, unlike
// after Delete. It suits values rewritten often, such as refreshed OAuth
// tokens; call it after Put, in the same transaction to make the pair atomic
// (see WithDB). Put followed by Prune is also the way to replace a leaked
// value: Delete then Put restarts at version 1, which lets someone with
// database write access substitute a saved copy of the old version 1 (see
// the package documentation).
//
// Deleted rows are not securely erased: they can remain in WAL, backups and
// dead tuples until those are recycled.
func (s *Store) Prune(ctx context.Context, orgID int64, key string, keep int) (int, error) {
	if keep < 1 {
		return 0, ErrKeep
	}
	// One statement, so it sees one snapshot: the cutoff is the oldest
	// version to keep (none when there are keep versions or fewer), and the
	// existence check sees the rows before the delete.
	var deleted int
	var exists bool
	err := s.db.QueryRow(ctx, `
		with cutoff as (
			select version from secstore_secrets
			where org_id = $1 and k = $2
			order by version desc
			offset $3 - 1 limit 1
		), gone as (
			delete from secstore_secrets s using cutoff
			where s.org_id = $1 and s.k = $2 and s.version < cutoff.version
			returning 1
		)
		select
			(select count(*) from gone),
			exists (select 1 from secstore_secrets where org_id = $1 and k = $2)`,
		orgID, key, keep,
	).Scan(&deleted, &exists)
	if err != nil {
		return 0, fmt.Errorf("secstore: prune: %w", err)
	}
	if !exists {
		return 0, ErrNotFound
	}
	return deleted, nil
}

// RewrapAll re-wraps every DEK currently wrapped by oldKEKID with the
// KeyWrapper's current key, across all versions. Ciphertexts are left
// untouched. It returns the number of versions rewrapped.
//
// Only retire oldKEKID once no rows reference it: rows it still wraps can
// never be decrypted again. Every process must have stopped using it as
// primary before RewrapAll runs, otherwise rows they write meanwhile can be
// missed. Check that
//
//	select count(*) from secstore_secrets where kek_id = <oldKEKID>
//
// returns 0 before removing the key.
func (s *Store) RewrapAll(ctx context.Context, oldKEKID string) (int, error) {
	const batch = 100
	type item struct {
		loc
		format  int16
		wrapped []byte
	}
	var n int
	var last *item
	for {
		var lastOrg *int64
		var lastKey string
		var lastVersion int
		if last != nil {
			lastOrg, lastKey, lastVersion = &last.orgID, last.key, last.version
		}
		rows, err := s.db.Query(ctx, `
			select org_id, k, version, format, dek_wrapped
			from secstore_secrets
			where kek_id = $1 and ($2::bigint is null or (org_id, k, version) > ($2, $3, $4))
			order by org_id, k, version
			limit $5`,
			oldKEKID, lastOrg, lastKey, lastVersion, batch,
		)
		if err != nil {
			return n, fmt.Errorf("secstore: rewrap: %w", err)
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (item, error) {
			var it item
			err := r.Scan(&it.orgID, &it.key, &it.version, &it.format, &it.wrapped)
			return it, err
		})
		if err != nil {
			return n, fmt.Errorf("secstore: rewrap: %w", err)
		}

		for _, it := range items {
			if err := s.rewrap(ctx, oldKEKID, it.loc, it.format, it.wrapped); err != nil {
				return n, err
			}
			n++
		}
		if len(items) < batch {
			return n, nil
		}
		last = &items[len(items)-1]
	}
}

func (s *Store) rewrap(ctx context.Context, oldKEKID string, l loc, format int16, wrapped []byte) error {
	if format != formatV2 {
		return fmt.Errorf("secstore: rewrap %d/%q v%d: unsupported format %d", l.orgID, l.key, l.version, format)
	}
	a := aad(format, purposeDEK, l)
	dek, err := s.kw.Unwrap(ctx, oldKEKID, wrapped, a)
	if err != nil {
		return fmt.Errorf("secstore: rewrap %d/%q v%d: unwrap: %w", l.orgID, l.key, l.version, err)
	}
	defer clear(dek)

	newID, newWrapped, err := s.kw.Wrap(ctx, dek, a)
	if err != nil {
		return fmt.Errorf("secstore: rewrap %d/%q v%d: wrap: %w", l.orgID, l.key, l.version, err)
	}
	if newID == oldKEKID {
		return fmt.Errorf("secstore: rewrap: kek %q is still the primary", oldKEKID)
	}

	// Only replace the DEK we unwrapped, in case a concurrent RewrapAll got
	// there first.
	_, err = s.db.Exec(ctx, `
		update secstore_secrets
		set kek_id = $1, dek_wrapped = $2
		where org_id = $3 and k = $4 and version = $5 and kek_id = $6 and dek_wrapped = $7`,
		newID, newWrapped, l.orgID, l.key, l.version, oldKEKID, wrapped,
	)
	if err != nil {
		return fmt.Errorf("secstore: rewrap %d/%q v%d: %w", l.orgID, l.key, l.version, err)
	}
	return nil
}
