package directory

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func TestWithRetryRetriesTransientFailure(t *testing.T) {
	d := &ldapDirectory{
		retries:         2,
		retryBackoff:    time.Millisecond,
		retryBackoffMax: 2 * time.Millisecond,
	}

	calls := 0
	identity, err := d.withRetry(context.Background(), func() (Identity, error) {
		calls++
		if calls < 3 {
			return Identity{}, &ldap.Error{
				ResultCode: ldap.ErrorNetwork,
				Err:        errors.New("dial failed"),
			}
		}
		return Identity{ExternalID: "user"}, nil
	})
	if err != nil {
		t.Fatalf("withRetry returned an error: %v", err)
	}
	if calls != 3 {
		t.Fatalf("withRetry called the operation %d times, want 3", calls)
	}
	if identity.ExternalID != "user" {
		t.Fatalf("withRetry returned %q, want user", identity.ExternalID)
	}
}

func TestWithRetryStopsOnVerdict(t *testing.T) {
	d := &ldapDirectory{
		retries:         2,
		retryBackoff:    time.Millisecond,
		retryBackoffMax: 2 * time.Millisecond,
	}

	calls := 0
	_, err := d.withRetry(context.Background(), func() (Identity, error) {
		calls++
		return Identity{}, ErrInvalidCredentials
	})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("withRetry returned %v, want ErrInvalidCredentials", err)
	}
	if calls != 1 {
		t.Fatalf("withRetry called the operation %d times, want 1", calls)
	}
}

func TestWithRetryStopsWhenContextEnds(t *testing.T) {
	d := &ldapDirectory{
		retries:         2,
		retryBackoff:    time.Second,
		retryBackoffMax: time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := d.withRetry(ctx, func() (Identity, error) {
		calls++
		cancel()
		return Identity{}, &ldap.Error{
			ResultCode: ldap.ErrorNetwork,
			Err:        errors.New("dial failed"),
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("withRetry returned %v, want context.Canceled", err)
	}
	if calls != 1 {
		t.Fatalf("withRetry called the operation %d times, want 1", calls)
	}
}

func TestIsTransientLDAPError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "network error",
			err:  &ldap.Error{ResultCode: ldap.ErrorNetwork, Err: errors.New("closed")},
			want: true,
		},
		{
			name: "server busy",
			err:  &ldap.Error{ResultCode: ldap.LDAPResultBusy, Err: errors.New("busy")},
			want: true,
		},
		{
			name: "invalid credentials",
			err:  ErrInvalidCredentials,
			want: false,
		},
		{
			name: "missing entry",
			err:  ErrNotFound,
			want: false,
		},
		{
			name: "dns timeout",
			err:  &net.DNSError{Err: "i/o timeout", Name: "ldap.example", IsTimeout: true},
			want: true,
		},
		{
			name: "wrapped network error",
			err:  errors.Join(errors.New("lookup"), &ldap.Error{ResultCode: ldap.ErrorNetwork, Err: errors.New("closed")}),
			want: true,
		},
		{
			name: "other error",
			err:  errors.New("bad filter"),
			want: false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isTransientLDAPError(test.err); got != test.want {
				t.Fatalf("isTransientLDAPError() = %v, want %v", got, test.want)
			}
		})
	}
}
