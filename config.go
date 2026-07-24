package cryden

import (
	"time"

	"github.com/crydensync/cryden/logger"
	"github.com/crydensync/cryden/store"
)

// Config wires an Engine. Stores are injected directly, not
// constructed internally — the engine never hardcodes a storage
// backend. To run against Postgres, construct
// store/postgres.PostgresUserStore etc. and assign them here; for
// tests, use store/memory equivalents.
type Config struct {
	// Required — no default exists for any of these.
	JWTSecret string
	Users     store.UserStore
	Sessions  store.SessionStore
	Audit     store.AuditStore

	// Optional — sensible defaults applied in New() if zero-valued.
	// These are tuning knobs, not security-critical secrets, so
	// defaulting them (unlike JWTSecret) is safe.
	AccessTokenTTL          time.Duration // default: 15 minutes
	BcryptCost              int           // default: bcrypt.DefaultCost (10)
	RefreshTokenByteLength  int           // default: 32
	RateLimitAttempts       int           // default: 10
	RateLimitWindow         time.Duration // default: 1 minute
	Logger                  logger.Logger // default: ConsoleJSONLogger
}

func (c *Config) validate() error {
	if c.JWTSecret == "" {
		return ErrMissingJWTSecret
	}
	if c.Users == nil {
		return ErrMissingUserStore
	}
	if c.Sessions == nil {
		return ErrMissingSessionStore
	}
	if c.Audit == nil {
		return ErrMissingAuditStore
	}
	return nil
}

func (c *Config) applyDefaults() {
	if c.AccessTokenTTL == 0 {
		c.AccessTokenTTL = 15 * time.Minute
	}
	if c.BcryptCost == 0 {
		c.BcryptCost = 10
	}
	if c.RefreshTokenByteLength == 0 {
		c.RefreshTokenByteLength = 32
	}
	if c.RateLimitAttempts == 0 {
		c.RateLimitAttempts = 10
	}
	if c.RateLimitWindow == 0 {
		c.RateLimitWindow = time.Minute
	}
	if c.Logger == nil {
		c.Logger = logger.NewConsoleJSONLogger()
	}
}
