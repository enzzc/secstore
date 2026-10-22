// Package secstore is a small envelope-encrypted secret store on top of
// PostgreSQL.
//
// Every secret gets its own random AES-256-GCM data encryption key (DEK).
// The DEK is wrapped by a key encryption key (KEK) provided by a KeyWrapper
// and stored next to the ciphertext. Postgres only ever sees ciphertext.
package secstore

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrNotFound is returned when no secret exists for an org and key.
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

// Store reads and writes envelope-encrypted secrets, scoped by org.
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

// Put encrypts plaintext and stores it under (orgID, key), replacing any
// existing value.
func (s *Store) Put(ctx context.Context, orgID int64, key string, plaintext []byte) error {
	sl, err := seal(ctx, s.kw, orgID, key, plaintext)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `
		insert into secstore_secrets (org_id, k, format, kek_id, dek_wrapped, ciphertext)
		values ($1, $2, $3, $4, $5, $6)
		on conflict (org_id, k) do update set
			format      = excluded.format,
			kek_id      = excluded.kek_id,
			dek_wrapped = excluded.dek_wrapped,
			ciphertext  = excluded.ciphertext,
			updated_at  = now()`,
		orgID, key, sl.format, sl.kekID, sl.dekWrapped, sl.ciphertext,
	)
	if err != nil {
		return fmt.Errorf("secstore: put: %w", err)
	}
	return nil
}

// Create encrypts plaintext and stores it under (orgID, key), or returns
// ErrExists if a secret is already stored there. Unlike Put, it never
// replaces an existing value.
func (s *Store) Create(ctx context.Context, orgID int64, key string, plaintext []byte) error {
	sl, err := seal(ctx, s.kw, orgID, key, plaintext)
	if err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `
		insert into secstore_secrets (org_id, k, format, kek_id, dek_wrapped, ciphertext)
		values ($1, $2, $3, $4, $5, $6)
		on conflict (org_id, k) do nothing`,
		orgID, key, sl.format, sl.kekID, sl.dekWrapped, sl.ciphertext,
	)
	if err != nil {
		return fmt.Errorf("secstore: create: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrExists
	}
	return nil
}

// Get returns the decrypted secret stored under (orgID, key), or
// ErrNotFound.
func (s *Store) Get(ctx context.Context, orgID int64, key string) ([]byte, error) {
	var sl sealed
	err := s.db.QueryRow(ctx, `
		select format, kek_id, dek_wrapped, ciphertext
		from secstore_secrets
		where org_id = $1 and k = $2`,
		orgID, key,
	).Scan(&sl.format, &sl.kekID, &sl.dekWrapped, &sl.ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("secstore: get: %w", err)
	}
	return open(ctx, s.kw, orgID, key, sl)
}

// Delete removes the secret stored under (orgID, key), or returns
// ErrNotFound.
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

// RewrapAll re-wraps every DEK currently wrapped by oldKEKID with the
// KeyWrapper's current key. Ciphertexts are left untouched. It returns the
// number of secrets rewrapped; once no rows reference oldKEKID, it can be
// retired.
func (s *Store) RewrapAll(ctx context.Context, oldKEKID string) (int, error) {
	const batch = 100
	type item struct {
		orgID   int64
		key     string
		format  int16
		wrapped []byte
	}
	var n int
	var last *item
	for {
		var lastOrg *int64
		var lastKey string
		if last != nil {
			lastOrg, lastKey = &last.orgID, last.key
		}
		rows, err := s.db.Query(ctx, `
			select org_id, k, format, dek_wrapped
			from secstore_secrets
			where kek_id = $1 and ($2::bigint is null or (org_id, k) > ($2, $3))
			order by org_id, k
			limit $4`,
			oldKEKID, lastOrg, lastKey, batch,
		)
		if err != nil {
			return n, fmt.Errorf("secstore: rewrap: %w", err)
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (item, error) {
			var it item
			err := r.Scan(&it.orgID, &it.key, &it.format, &it.wrapped)
			return it, err
		})
		if err != nil {
			return n, fmt.Errorf("secstore: rewrap: %w", err)
		}

		for _, it := range items {
			if err := s.rewrap(ctx, oldKEKID, it.orgID, it.key, it.format, it.wrapped); err != nil {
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

func (s *Store) rewrap(ctx context.Context, oldKEKID string, orgID int64, key string, format int16, wrapped []byte) error {
	if format != formatV1 {
		return fmt.Errorf("secstore: rewrap %d/%q: unsupported format %d", orgID, key, format)
	}
	a := aad(format, purposeDEK, orgID, key)
	dek, err := s.kw.Unwrap(ctx, oldKEKID, wrapped, a)
	if err != nil {
		return fmt.Errorf("secstore: rewrap %d/%q: unwrap: %w", orgID, key, err)
	}
	defer clear(dek)

	newID, newWrapped, err := s.kw.Wrap(ctx, dek, a)
	if err != nil {
		return fmt.Errorf("secstore: rewrap %d/%q: wrap: %w", orgID, key, err)
	}
	if newID == oldKEKID {
		return fmt.Errorf("secstore: rewrap: kek %q is still the primary", oldKEKID)
	}

	// Only replace the DEK we unwrapped: if a concurrent Put changed the row,
	// it already carries a fresh DEK wrapped with the current key.
	_, err = s.db.Exec(ctx, `
		update secstore_secrets
		set kek_id = $1, dek_wrapped = $2, updated_at = now()
		where org_id = $3 and k = $4 and kek_id = $5 and dek_wrapped = $6`,
		newID, newWrapped, orgID, key, oldKEKID, wrapped,
	)
	if err != nil {
		return fmt.Errorf("secstore: rewrap %d/%q: %w", orgID, key, err)
	}
	return nil
}
