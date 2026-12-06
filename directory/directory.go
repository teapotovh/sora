// Package directory resolves mail identities from an external LDAP directory.
//
// Sora normally keeps addresses and password hashes in PostgreSQL. This fork uses
// the directory as the only identity source: a login is an LDAP bind, and an
// address is resolved with an LDAP search. PostgreSQL keeps only the local mail
// tenant (quota, deletion state, mailboxes, messages).
package directory

import (
	"context"
	"errors"
)

var (
	// ErrNotFound means no directory entry matches the address or ID.
	ErrNotFound = errors.New("directory entry not found")
	// ErrInvalidCredentials means the entry exists but the password is wrong.
	ErrInvalidCredentials = errors.New("invalid directory credentials")
	// ErrTooManyMatches means the directory returned more than one entry.
	ErrTooManyMatches = errors.New("too many directory matches")
)

// Identity is one directory user.
//
// ExternalID is stable across renames (entryuuid in the default configuration).
// PrimaryAddress is the canonical mail address. Addresses includes the primary
// address and every alias.
type Identity struct {
	DN             string
	ExternalID     string
	PrimaryAddress string
	Addresses      []string
	Quota          *int64
	Enabled        bool
}

// Directory authenticates and resolves mail users.
type Directory interface {
	// Authenticate resolves address, checks password with an LDAP bind, and
	// returns the matching identity.
	Authenticate(ctx context.Context, address, password string) (Identity, error)
	// Lookup resolves address without checking a password.
	Lookup(ctx context.Context, address string) (Identity, error)
	// LookupRecipient resolves a delivery recipient without checking a password.
	LookupRecipient(ctx context.Context, address string) (Identity, error)
	// LookupByID resolves an external ID without checking a password.
	LookupByID(ctx context.Context, externalID string) (Identity, error)
	// Close releases pooled connections.
	Close()
}
