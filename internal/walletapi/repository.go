// The one database read of the wallet-backed routes: the names of the console users who asked for open payouts.

package walletapi

import (
	"cmp"
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// consoleUserNames returns the full name, or the email when there is none, of each console user id given, keyed by id; ids that are not uuids are skipped.
func consoleUserNames(ctx context.Context, db bun.IDB, ids []string) (map[string]string, error) {
	parsed := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if u, err := uuid.Parse(id); err == nil {
			parsed = append(parsed, u)
		}
	}
	out := map[string]string{}
	if len(parsed) == 0 {
		return out, nil
	}
	var users []model.ConsoleUser
	if err := db.NewSelect().Model(&users).Where("id IN (?)", bun.In(parsed)).Scan(ctx); err != nil {
		return nil, fmt.Errorf("walletapi: console user names: %w", store.Wrap(err))
	}
	for _, u := range users {
		out[u.ID.String()] = cmp.Or(u.FullName, u.Email)
	}
	return out, nil
}
