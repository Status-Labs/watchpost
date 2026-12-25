package auth

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/db"
)

// store is the database, or a fake in tests. Every method is atomic. Lookups
// return pgx.ErrNoRows when there's no match.
type store interface {
	CreateOAuthClient(context.Context, db.CreateOAuthClientParams) error
	GetOAuthClient(ctx context.Context, id string) (db.OauthClient, error)
	CreateWorkspaceWithCode(context.Context, db.CreateWorkspaceWithCodeParams) error
	CreateWorkspaceWithKey(ctx context.Context, hash string) error
	// TakeAuthCode deletes the code it returns, so only one caller gets it.
	TakeAuthCode(ctx context.Context, hash string) (db.AuthCode, error)
	CreateTokenPair(context.Context, db.CreateTokenPairParams) error
	GetToken(ctx context.Context, hash string) (db.Token, error)
	TouchWorkspace(ctx context.Context, workspaceID string) error
	// UpdateGrant applies what decide returns for a token, nil if it doesn't
	// exist. No other change to the token's grant happens in between.
	UpdateGrant(ctx context.Context, hash string, decide func(*db.Token) grantChange) error
}

// grantChange is what to do with a token's grant: nothing, delete it, or retire
// the token and replace the grant's access token with a new pair.
type grantChange struct {
	revoke bool
	rotate *db.CreateTokenPairParams
}

type pgStore struct {
	*db.Queries
	pool *pgxpool.Pool
}

func (s pgStore) UpdateGrant(ctx context.Context, hash string, decide func(*db.Token) grantChange) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.WithTx(tx)
		if _, err := q.LockTokenWorkspace(ctx, hash); err != nil {
			return err
		}
		// Read after taking the lock: a concurrent request may have used the token.
		token, err := q.GetToken(ctx, hash)
		if errors.Is(err, pgx.ErrNoRows) {
			decide(nil)
			return nil
		}
		if err != nil {
			return err
		}
		switch change := decide(&token); {
		case change.revoke && token.GrantID == nil:
			return q.DeleteToken(ctx, hash)
		case change.revoke:
			return q.DeleteGrant(ctx, token.GrantID)
		case change.rotate != nil:
			if n, err := q.RotateToken(ctx, hash); err != nil || n != 1 {
				return errors.Join(errors.New("refresh token not rotated"), err)
			}
			if err := q.DeleteGrantAccessTokens(ctx, token.GrantID); err != nil {
				return err
			}
			return q.CreateTokenPair(ctx, *change.rotate)
		}
		return nil
	})
}
