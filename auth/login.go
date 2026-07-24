package auth

import (
	"context"

	"github.com/crydensync/cryden/logger"
	"github.com/crydensync/cryden/security"
	"github.com/crydensync/cryden/store"
	"github.com/crydensync/cryden/token"
)

// Login authenticates a user and issues a new session (access + refresh
// token pair). callerIP and userAgent are required, caller-supplied —
// never inferred inside the engine.
func Login(
	ctx context.Context,
	users store.UserStore,
	sessions store.SessionStore,
	hasher security.Hasher,
	ids security.IDGenerator,
	refreshGen token.TokenGenerator,
	jwtIssuer *token.JWTIssuer,
	limiter security.RateLimiter,
	audit store.AuditStore,
	log logger.Logger,
	email string,
	password string,
	callerIP string,
	userAgent string,
) (Tokens, error) {
	allowed, err := limiter.Allow(ctx, "login:"+callerIP+":"+email)
	if err != nil {
		log.Error("login: rate limiter error", map[string]string{"error": err.Error()})
		return Tokens{}, err
	}
	if !allowed {
		log.Warn("login: rate limited", map[string]string{"ip": callerIP})
		return Tokens{}, ErrRateLimited
	}

	user, err := users.GetByEmail(ctx, email)
	if err != nil {
		recordLoginFailure(ctx, audit, log, "", callerIP, "no_such_user")
		return Tokens{}, ErrInvalidCredentials
	}

	if err := hasher.Compare(user.PasswordHash, password); err != nil {
		recordLoginFailure(ctx, audit, log, user.ID, callerIP, "wrong_password")
		return Tokens{}, ErrInvalidCredentials
	}

	sessionID, err := ids.New()
	if err != nil {
		return Tokens{}, err
	}

	rawRefresh, err := refreshGen.New()
	if err != nil {
		return Tokens{}, err
	}

	// A fresh login starts a new rotation family — the session's own
	// ID doubles as its family_id at creation time.
	session := store.Session{
		ID:        sessionID,
		FamilyID:  sessionID,
		UserID:    user.ID,
		TokenHash: token.HashToken(rawRefresh),
		IP:        callerIP,
		UserAgent: userAgent,
	}

	if err := sessions.Create(ctx, session); err != nil {
		return Tokens{}, err
	}

	accessToken, err := jwtIssuer.Issue(user.ID)
	if err != nil {
		return Tokens{}, err
	}

	if err := audit.Record(ctx, store.AuditEvent{
		Type:   store.EventLoginSuccess,
		UserID: user.ID,
		IP:     callerIP,
	}); err != nil {
		log.Error("login: audit record failed", map[string]string{"error": err.Error(), "user_id": user.ID})
	}

	log.Info("login: completed", map[string]string{"user_id": user.ID})

	return Tokens{AccessToken: accessToken, RefreshToken: rawRefresh}, nil
}

func recordLoginFailure(ctx context.Context, audit store.AuditStore, log logger.Logger, userID, callerIP, reason string) {
	if err := audit.Record(ctx, store.AuditEvent{
		Type:     store.EventLoginFailed,
		UserID:   userID,
		IP:       callerIP,
		Metadata: map[string]string{"reason": reason},
	}); err != nil {
		log.Error("login: audit record failed", map[string]string{"error": err.Error()})
	}
	log.Warn("login: failed attempt", map[string]string{"ip": callerIP, "reason": reason})
}
