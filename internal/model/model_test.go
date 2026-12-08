// Checks against a real test database that the structs match the schema: rows with ids, text lists, network
// addresses, decimals and database defaults are inserted, read back and compared, a duplicate email comes
// back as a conflict, and an outbox row can be written inside a transaction.

package model_test

import (
	"context"
	"testing"

	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// TestRowsRoundTrip checks that rows with ids, arrays, addresses, decimals and database defaults save and load unchanged.
func TestRowsRoundTrip(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	org := testdb.Organization(t, db)
	user := testdb.ConsoleUser(t, db)
	app := testdb.App(t, db, org)
	require.NotZero(t, org.ID)
	require.NotZero(t, org.PublicID)
	require.NotZero(t, app.AppID)
	require.Equal(t, "draft", app.Status)
	require.False(t, app.CreatedAt.IsZero())

	ip := "198.51.100.4"
	key := model.APIKey{
		AppID:      app.AppID,
		ID:         store.NewID(),
		Kind:       "secret",
		KeyID:      "uf_sk_test_ABCDEFGH12345678",
		SecretHash: []byte{1, 2, 3},
		Label:      "server",
		AllowedIPs: []string{"198.51.100.0/24", "2001:db8::/32"},
		CreatedBy:  user.ID,
		LastUsedIP: &ip,
	}
	_, err := db.NewInsert().Model(&key).Returning("*").Exec(ctx)
	require.NoError(t, err)
	var got model.APIKey
	require.NoError(t, db.NewSelect().Model(&got).Where("app_id = ?", app.AppID).Where("id = ?", key.ID).Scan(ctx))
	require.Equal(t, []string{"198.51.100.0/24", "2001:db8::/32"}, got.AllowedIPs)
	require.Equal(t, []string{}, got.Scopes)
	require.Nil(t, got.AllowedOrigins)
	require.Equal(t, ip, *got.LastUsedIP)
	require.Equal(t, []byte{1, 2, 3}, got.SecretHash)

	limit := decimal.RequireFromString("2500.50")
	tier := model.TierLimit{AppID: app.AppID, ID: store.NewID(), Tier: 1, Version: 1, Name: "basic", DepositLimitUSDDay: &limit, ChangedBy: &user.ID}
	_, err = db.NewInsert().Model(&tier).Returning("*").Exec(ctx)
	require.NoError(t, err)
	var gotTier model.TierLimit
	require.NoError(t, db.NewSelect().Model(&gotTier).Where("app_id = ?", app.AppID).Where("id = ?", tier.ID).Scan(ctx))
	require.True(t, limit.Equal(*gotTier.DepositLimitUSDDay))
	require.Nil(t, gotTier.MaxLeverage)

	_, err = db.NewInsert().Model(&model.ConsoleUser{ID: store.NewID(), Email: user.Email, FullName: "dup"}).Exec(ctx)
	require.ErrorIs(t, store.Wrap(err), store.ErrConflict)

	err = store.InTx(ctx, db.DB, func(ctx context.Context, tx bun.Tx) error {
		_, err := tx.NewInsert().Model(&model.Outbox{AppID: app.AppID, ID: store.NewID(), Topic: "t", DedupeKey: "k", Payload: []byte(`{"a":1}`)}).Exec(ctx)
		return err
	})
	require.NoError(t, err)
}
