package directory

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/retry"
)

type ldapDirectory struct {
	cfg             config.LDAPConfig
	timeout         time.Duration
	retries         int
	retryBackoff    time.Duration
	retryBackoffMax time.Duration
	tls             *tls.Config
	pool            chan *ldap.Conn
}

// NewLDAP creates the LDAP directory client.
func NewLDAP(cfg config.LDAPConfig) (Directory, error) {
	if cfg.URL == "" {
		return nil, errors.New("ldap: url is required")
	}
	if cfg.BaseDN == "" {
		return nil, errors.New("ldap: base_dn is required")
	}
	if cfg.UserFilter == "" || !strings.Contains(cfg.UserFilter, "%s") {
		return nil, errors.New("ldap: user_filter must contain %s")
	}
	if cfg.RecipientFilter == "" {
		cfg.RecipientFilter = "(mail=%s)"
	}
	if !strings.Contains(cfg.RecipientFilter, "%s") {
		return nil, errors.New("ldap: recipient_filter must contain %s")
	}
	if cfg.IDAttribute == "" {
		cfg.IDAttribute = "entryuuid"
	}
	if cfg.MailAttribute == "" {
		cfg.MailAttribute = "mail"
	}
	if cfg.Connections <= 0 {
		cfg.Connections = 8
	}

	d := &ldapDirectory{
		cfg:             cfg,
		timeout:         cfg.GetTimeout(),
		retries:         cfg.GetRetries(),
		retryBackoff:    cfg.GetRetryBackoff(),
		retryBackoffMax: cfg.GetRetryBackoffMax(),
		tls: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.TLSInsecureSkipVerify, //nolint:gosec // explicit operator choice
		},
		pool: make(chan *ldap.Conn, cfg.Connections),
	}

	// Fail at startup, not on the first login, when the directory is unreachable
	// or the service credentials are wrong.
	conn, err := d.dial(context.Background())
	if err != nil {
		return nil, fmt.Errorf("ldap: connect: %w", err)
	}
	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		conn.Close()
		return nil, fmt.Errorf("ldap: bind service account: %w", err)
	}
	d.release(conn)

	logger.Info("LDAP: directory client ready", "url", cfg.URL, "base_dn", cfg.BaseDN)
	return d, nil
}

func (d *ldapDirectory) Close() {
	for {
		select {
		case conn := <-d.pool:
			conn.Close()
		default:
			return
		}
	}
}

func (d *ldapDirectory) dial(ctx context.Context) (*ldap.Conn, error) {
	opts := []ldap.DialOpt{
		ldap.DialWithDialer(&net.Dialer{Timeout: d.timeout}),
	}
	if strings.HasPrefix(strings.ToLower(d.cfg.URL), "ldaps://") {
		opts = append(opts, ldap.DialWithTLSConfig(d.tls))
	}

	conn, err := ldap.DialURL(d.cfg.URL, opts...)
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(d.timeout)

	if d.cfg.StartTLS && !strings.HasPrefix(strings.ToLower(d.cfg.URL), "ldaps://") {
		if err := conn.StartTLS(d.tls); err != nil {
			conn.Close()
			return nil, err
		}
	}

	if err := ctx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// serviceConn returns a connection bound as the service account. The caller must
// pass it to release or close it.
func (d *ldapDirectory) serviceConn(ctx context.Context) (*ldap.Conn, error) {
	select {
	case conn := <-d.pool:
		if err := ctx.Err(); err != nil {
			d.closeConn(conn)
			return nil, err
		}
		return conn, nil
	default:
	}

	conn, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := conn.Bind(d.cfg.BindDN, d.cfg.BindPassword); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (d *ldapDirectory) release(conn *ldap.Conn) {
	select {
	case d.pool <- conn:
	default:
		conn.Close()
	}
}

func (d *ldapDirectory) closeConn(conn *ldap.Conn) {
	conn.Close()
}

func (d *ldapDirectory) Lookup(ctx context.Context, address string) (Identity, error) {
	return d.withRetry(ctx, func() (Identity, error) {
		return d.lookup(ctx, d.addressFilter(address))
	})
}

func (d *ldapDirectory) LookupRecipient(ctx context.Context, address string) (Identity, error) {
	return d.withRetry(ctx, func() (Identity, error) {
		return d.lookup(ctx, d.recipientAddressFilter(address))
	})
}

func (d *ldapDirectory) LookupByID(ctx context.Context, externalID string) (Identity, error) {
	filter := fmt.Sprintf("(%s=%s)", d.cfg.IDAttribute, ldap.EscapeFilter(externalID))
	return d.withRetry(ctx, func() (Identity, error) {
		return d.lookup(ctx, filter)
	})
}

func (d *ldapDirectory) Authenticate(ctx context.Context, address, password string) (Identity, error) {
	if password == "" {
		return Identity{}, ErrInvalidCredentials
	}
	return d.withRetry(ctx, func() (Identity, error) {
		return d.authenticate(ctx, address, password)
	})
}

func (d *ldapDirectory) authenticate(ctx context.Context, address, password string) (Identity, error) {
	identity, err := d.lookup(ctx, d.addressFilter(address))
	if err != nil {
		return Identity{}, err
	}
	if !identity.Enabled {
		return Identity{}, ErrInvalidCredentials
	}

	conn, err := d.dial(ctx)
	if err != nil {
		return Identity{}, fmt.Errorf("ldap: connect for bind: %w", err)
	}
	defer conn.Close()

	if err := conn.Bind(identity.DN, password); err != nil {
		var ldapErr *ldap.Error
		if errors.As(err, &ldapErr) && ldapErr.ResultCode == ldap.LDAPResultInvalidCredentials {
			return Identity{}, ErrInvalidCredentials
		}
		return Identity{}, fmt.Errorf("ldap: bind %q: %w", identity.DN, err)
	}

	return identity, nil
}

// withRetry runs an LDAP operation until it succeeds, the error is a verdict
// on the caller rather than a failure of the directory, or the context ends.
// It retries only transient failures, such as a DNS timeout or a reset
// connection, with exponential backoff.
func (d *ldapDirectory) withRetry(ctx context.Context, op func() (Identity, error)) (Identity, error) {
	attempts := d.retries + 1
	if attempts < 1 {
		attempts = 1
	}
	initialBackoff := d.retryBackoff
	if initialBackoff <= 0 {
		initialBackoff = time.Millisecond
	}
	maxBackoff := d.retryBackoffMax
	if maxBackoff < initialBackoff {
		maxBackoff = initialBackoff
	}
	backoff := retry.ExponentialBackoff(retry.BackoffConfig{
		InitialInterval: initialBackoff,
		MaxInterval:     maxBackoff,
		Multiplier:      2.0,
		Jitter:          true,
	})

	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			delay := backoff(attempt)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return Identity{}, ctx.Err()
			case <-timer.C:
			}
		}

		identity, err := op()
		if err == nil {
			return identity, nil
		}
		if ctx.Err() != nil {
			return Identity{}, ctx.Err()
		}
		if !isTransientLDAPError(err) {
			return Identity{}, err
		}

		lastErr = err
		if attempt+1 < attempts {
			logger.Warn("LDAP: transient failure, retrying",
				"attempt", attempt+1,
				"attempts", attempts,
				"backoff", backoff(attempt+1),
				"error", err)
		}
	}
	return Identity{}, lastErr
}

// isTransientLDAPError reports whether retrying the operation can succeed. A
// missing entry, a wrong password, or a reused connection that the server
// closed all need a different answer from the caller, not another attempt.
func isTransientLDAPError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrInvalidCredentials) ||
		errors.Is(err, ErrTooManyMatches) ||
		errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		switch ldapErr.ResultCode {
		case ldap.ErrorNetwork,
			ldap.LDAPResultServerDown,
			ldap.LDAPResultBusy,
			ldap.LDAPResultUnavailable,
			ldap.LDAPResultTimeout,
			ldap.LDAPResultConnectError:
			return true
		}
	}

	var netErr net.Error
	return errors.As(err, &netErr)
}

func (d *ldapDirectory) addressFilter(address string) string {
	return strings.ReplaceAll(d.cfg.UserFilter, "%s", ldap.EscapeFilter(address))
}

func (d *ldapDirectory) recipientAddressFilter(address string) string {
	return strings.ReplaceAll(d.cfg.RecipientFilter, "%s", ldap.EscapeFilter(address))
}

func (d *ldapDirectory) lookup(ctx context.Context, filter string) (Identity, error) {
	conn, err := d.serviceConn(ctx)
	if err != nil {
		return Identity{}, fmt.Errorf("ldap: get connection: %w", err)
	}

	attrs := make([]string, 0, 6)
	for _, attr := range []string{
		d.cfg.IDAttribute,
		d.cfg.MailAttribute,
		d.cfg.AliasAttribute,
		d.cfg.QuotaAttribute,
		d.cfg.EnabledAttribute,
	} {
		if attr != "" {
			attrs = append(attrs, attr)
		}
	}

	searchRequest := ldap.NewSearchRequest(
		d.cfg.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2,
		int(d.timeout.Seconds()),
		false,
		filter,
		attrs,
		nil,
	)

	result, err := conn.Search(searchRequest)
	if err != nil {
		// A search error can leave the connection out of step. Do not put it back.
		conn.Close()
		return Identity{}, fmt.Errorf("ldap: search: %w", err)
	}
	d.release(conn)

	switch len(result.Entries) {
	case 0:
		return Identity{}, ErrNotFound
	case 1:
		return d.identity(result.Entries[0])
	default:
		return Identity{}, ErrTooManyMatches
	}
}

func (d *ldapDirectory) identity(entry *ldap.Entry) (Identity, error) {
	externalID := strings.TrimSpace(attrValue(entry, d.cfg.IDAttribute))
	if externalID == "" {
		return Identity{}, fmt.Errorf("ldap: entry %q has no %s", entry.DN, d.cfg.IDAttribute)
	}

	primary := normalizeAddress(attrValue(entry, d.cfg.MailAttribute))
	if primary == "" {
		return Identity{}, fmt.Errorf("ldap: entry %q has no %s", entry.DN, d.cfg.MailAttribute)
	}

	addresses := []string{primary}
	seen := map[string]bool{primary: true}
	for _, alias := range attrValues(entry, d.cfg.AliasAttribute) {
		alias = normalizeAddress(alias)
		if alias == "" || seen[alias] {
			continue
		}
		seen[alias] = true
		addresses = append(addresses, alias)
	}

	identity := Identity{
		DN:             entry.DN,
		ExternalID:     externalID,
		PrimaryAddress: primary,
		Addresses:      addresses,
		Enabled:        true,
	}

	if d.cfg.QuotaAttribute != "" {
		if raw := strings.TrimSpace(attrValue(entry, d.cfg.QuotaAttribute)); raw != "" {
			if quota, err := strconv.ParseInt(raw, 10, 64); err == nil && quota > 0 {
				identity.Quota = &quota
			}
		}
	}

	if d.cfg.EnabledAttribute != "" {
		if raw := strings.TrimSpace(attrValue(entry, d.cfg.EnabledAttribute)); raw != "" {
			switch strings.ToLower(raw) {
			case "0", "false", "no", "off", "disabled":
				identity.Enabled = false
			}
		}
	}

	return identity, nil
}

// attrValues returns the values of name, comparing attribute names without case.
// LDAP attribute names are case-insensitive, but go-ldap's Entry accessors are not.
func attrValues(entry *ldap.Entry, name string) []string {
	if name == "" {
		return nil
	}
	for _, attr := range entry.Attributes {
		if strings.EqualFold(attr.Name, name) {
			return attr.Values
		}
	}
	return nil
}

func attrValue(entry *ldap.Entry, name string) string {
	values := attrValues(entry, name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func normalizeAddress(address string) string {
	return strings.ToLower(strings.TrimSpace(address))
}
