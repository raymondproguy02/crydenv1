CrydenSync

An embeddable, framework-agnostic authentication engine for Go. Import it, configure it, own your users.

```go
import "github.com/crydensync/cryden"
```

Why

Every project ends up rewriting auth from scratch, or handing user data to a third-party provider. CrydenSync is a library, not a service — your users, sessions, and audit logs stay in your own database, under your own control.

· Own your users — no hosted service, no data leaving your infrastructure
· No vendor lock-in — plain Postgres tables, no proprietary format
· Framework-agnostic — no request/response objects, no assumptions about your HTTP layer
· Zero telemetry — the engine never phones home. Logs and audit events go wherever you wire them, never to us

Install

```bash
go get github.com/crydensync/cryden
```

Quickstart

Runs with zero setup using the in-memory store — good for trying it out or writing tests:

```go
package main

import (
	"context"
	"os"

	"github.com/crydensync/cryden"
	"github.com/crydensync/cryden/store/memory"
)

func main() {
	ctx := context.Background()

	engine, err := cryden.New(cryden.Config{
		JWTSecret: os.Getenv("JWT_SECRET"),
		Users:     memory.NewUserStore(),
		Sessions:  memory.NewSessionStore(),
		Audit:     memory.NewAuditStore(),
	})
	if err != nil {
		panic(err)
	}

	user, err := cryden.SignUp(ctx, engine, "alice@example.com", "SecurePass123!", "1.2.3.4")
	if err != nil {
		panic(err)
	}

	tokens, err := cryden.Login(ctx, engine, "alice@example.com", "SecurePass123!", "1.2.3.4", "some-user-agent")
	if err != nil {
		panic(err)
	}

	userID, err := cryden.VerifyToken(engine, tokens.AccessToken)
	_ = user
	_ = userID
}
```

Running against Postgres

1. Run the migration in store/postgres/migrations/0001_initial_schema.up.sql against your database.
2. Requires Postgres 13+ (uses the built-in gen_random_uuid()).
3. Swap the memory stores for the Postgres ones:

```go
import (
	"database/sql"

	_ "github.com/lib/pq"
	"github.com/crydensync/cryden/store/postgres"
)

db, err := sql.Open("postgres", os.Getenv("DATABASE_URL"))

engine, err := cryden.New(cryden.Config{
	JWTSecret: os.Getenv("JWT_SECRET"),
	Users:     postgres.NewUserStore(db),
	Sessions:  postgres.NewSessionStore(db),
	Audit:     postgres.NewAuditStore(db),
})
```

Works with any standard Postgres — Supabase, Neon, RDS, self-hosted, etc. If your provider offers both a direct and a connection-pooled URL, use the direct (or session-mode pooled) connection string — the engine relies on multi-statement transactions during token rotation, which can misbehave under transaction-mode pgbouncer poolers.

What's in v1

· Signup, login, logout (single device + all devices)
· JWT access tokens + rotating opaque refresh tokens with theft/reuse detection
· Session listing and revocation
· Rate limiting, bcrypt password hashing, audit logging
· One storage backend: Postgres (interface-based, more can be added later)

What's not in v1 (yet)

CLI, HTTP API, and language SDKs are separate repositories that wrap this engine — this repo is the core library only. MFA, social login, SAML, and other advanced auth methods are planned for later releases.

License

MIT — see LICENSE.
