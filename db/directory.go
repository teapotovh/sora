package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/directory"
	"github.com/migadu/sora/server"
)

// SetDirectory sets the external identity source for this database handle.
// Every pool of a resilient database must receive the same directory.
func (db *Database) SetDirectory(d directory.Directory) {
	db.directory = d
}

// Directory returns the configured identity source, or nil.
func (db *Database) Directory() directory.Directory {
	return db.directory
}

// Authenticate checks a password against the directory and materializes the
// matching mail tenant. It returns the local account ID.
func (db *Database) Authenticate(ctx context.Context, address, password string) (int64, error) {
	if db.directory == nil {
		return 0, errors.New("ldap directory is not configured")
	}

	identity, err := db.directory.Authenticate(ctx, address, password)
	if err != nil {
		return 0, mapDirectoryError(err)
	}
	return db.EnsureAccount(ctx, identity)
}

// LookupAddress resolves an address through the directory without checking a
// password and materializes the matching mail tenant.
func (db *Database) LookupAddress(ctx context.Context, address string) (int64, error) {
	if db.directory == nil {
		return 0, errors.New("ldap directory is not configured")
	}

	identity, err := db.directory.LookupRecipient(ctx, address)
	if err != nil {
		return 0, mapDirectoryError(err)
	}
	return db.EnsureAccount(ctx, identity)
}

// ResolveAddress returns the directory identity for an address without creating
// a local tenant.
func (db *Database) ResolveAddress(ctx context.Context, address string) (directory.Identity, error) {
	if db.directory == nil {
		return directory.Identity{}, errors.New("ldap directory is not configured")
	}
	identity, err := db.directory.LookupRecipient(ctx, address)
	if err != nil {
		return directory.Identity{}, mapDirectoryError(err)
	}
	return identity, nil
}

// ResolveExternalID returns the directory identity for a stable external ID.
func (db *Database) ResolveExternalID(ctx context.Context, externalID string) (directory.Identity, error) {
	if db.directory == nil {
		return directory.Identity{}, errors.New("ldap directory is not configured")
	}
	identity, err := db.directory.LookupByID(ctx, externalID)
	if err != nil {
		return directory.Identity{}, mapDirectoryError(err)
	}
	return identity, nil
}

// EnsureAccount creates or updates the local mail tenant for an LDAP identity.
//
// The external ID is the tenant key. A legacy account (created before this fork)
// has no external ID and is matched by its primary address on first use. A
// tenant whose row is soft-deleted is restored when the directory user still
// exists, unless a purge was already requested.
func (db *Database) EnsureAccount(ctx context.Context, identity directory.Identity) (int64, error) {
	if identity.ExternalID == "" {
		return 0, errors.New("ldap identity has no external ID")
	}

	address, err := server.NewAddress(identity.PrimaryAddress)
	if err != nil {
		return 0, fmt.Errorf("ldap identity has an invalid primary address %q: %w", identity.PrimaryAddress, err)
	}
	primary := address.FullAddress()

	var (
		accountID      int64
		currentAddress string
		deletedAt      *time.Time
		purgeRequested *time.Time
	)

	err = db.GetReadPoolWithContext(ctx).QueryRow(ctx, `
		SELECT id, COALESCE(primary_address, ''), deleted_at, purge_requested_at
		FROM accounts
		WHERE external_id = $1
	`, identity.ExternalID).Scan(&accountID, &currentAddress, &deletedAt, &purgeRequested)
	if err == nil {
		if purgeRequested != nil {
			return 0, consts.ErrUserNotFound
		}
		if !strings.EqualFold(currentAddress, primary) || deletedAt != nil {
			_, err = db.GetWritePool().Exec(ctx, `
				UPDATE accounts
				SET primary_address = $2,
				    deleted_at = NULL
				WHERE id = $1
			`, accountID, primary)
			if err != nil {
				return 0, fmt.Errorf("failed to update mail tenant %d: %w", accountID, err)
			}
		}
		return accountID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("failed to look up mail tenant by external ID: %w", err)
	}

	err = db.GetWritePool().QueryRow(ctx, `
		INSERT INTO accounts (external_id, primary_address, storage_quota)
		VALUES ($1, $2, $3)
		ON CONFLICT (external_id) DO UPDATE
		SET primary_address = EXCLUDED.primary_address
		RETURNING id
	`, identity.ExternalID, primary, identity.Quota).Scan(&accountID)
	if err == nil {
		return accountID, nil
	}

	// A pre-fork account has no external ID but already owns this address.
	if isUniqueViolation(err) {
		err = db.GetWritePool().QueryRow(ctx, `
			UPDATE accounts
			SET external_id = $1,
			    deleted_at = NULL
			WHERE lower(primary_address) = lower($2)
			  AND purge_requested_at IS NULL
			RETURNING id
		`, identity.ExternalID, primary).Scan(&accountID)
		if err == nil {
			return accountID, nil
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, consts.ErrUserNotFound
		}
	}

	return 0, fmt.Errorf("failed to create mail tenant for %s: %w", primary, err)
}

func mapDirectoryError(err error) error {
	switch {
	case errors.Is(err, directory.ErrNotFound):
		return consts.ErrUserNotFound
	case errors.Is(err, directory.ErrInvalidCredentials):
		return ErrInvalidCredentials
	default:
		return err
	}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
