// The one database read of the dashboard package that no other package serves: failed webhook delivery attempts.

package dashboard

import (
	"context"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// failedDeliveries counts the app's webhook delivery attempts since the given time that got no 2xx response.
func failedDeliveries(ctx context.Context, db bun.IDB, appID int, since time.Time) (int64, error) {
	var n int64
	err := db.NewRaw(`
		SELECT count(*)
		FROM webhook_delivery AS d
		WHERE d.app_id = ? AND d.created_at >= ?
		  AND (d.response_code IS NULL OR d.response_code NOT BETWEEN 200 AND 299)`, appID, since).Scan(ctx, &n)
	if err != nil {
		return 0, fmt.Errorf("dashboard: failed deliveries: %w", store.Wrap(err))
	}
	return n, nil
}
