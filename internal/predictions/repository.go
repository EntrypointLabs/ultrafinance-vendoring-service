// The SQL behind the venue switches: read an app's rows, lock the app's switches while one changes, and save a row.

package predictions

import (
	"context"
	"fmt"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/lock"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// venuesOf returns every saved venue row of the app, keyed by venue.
func venuesOf(ctx context.Context, db bun.IDB, appID int) (map[string]model.AppPredictionVenue, error) {
	var rows []model.AppPredictionVenue
	if err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Scan(ctx); err != nil {
		return nil, fmt.Errorf("predictions: venues: %w", store.Wrap(err))
	}
	out := make(map[string]model.AppPredictionVenue, len(rows))
	for _, r := range rows {
		out[r.Venue] = r
	}
	return out, nil
}

// lockVenues holds the app's venue switches until the transaction ends, so two changes never interleave.
func lockVenues(ctx context.Context, tx bun.IDB, appID int) error {
	return lock.AdvisoryXact(ctx, tx, "vendoring:prediction-venue:app:"+strconv.Itoa(appID))
}

// saveVenue writes one venue row, adding it the first time.
func saveVenue(ctx context.Context, db bun.IDB, row *model.AppPredictionVenue) error {
	_, err := db.NewInsert().Model(row).
		On("conflict (app_id, venue) do update").
		Set("enabled = excluded.enabled").
		Set("updated_by = excluded.updated_by").
		Set("updated_by_actor = excluded.updated_by_actor").
		Set("updated_at = excluded.updated_at").
		Returning("*").
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("predictions: save venue: %w", store.Wrap(err))
	}
	return nil
}
