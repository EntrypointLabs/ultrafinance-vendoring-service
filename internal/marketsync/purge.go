// Deletes World prediction markets the sync delisted, once they have been delisted for a week. World lists short-term
// rolling markets that resolve within hours, so without this the catalog keeps every one forever. It runs hourly under
// the sync's own lock, so it never races a sync, in small batches each with its own transaction; a rerun finds nothing.

package marketsync

import (
	"context"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/lock"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the venue whose ended markets are purged, how long they stay delisted first, the batch size and how often a purge runs.
const (
	purgeVenue = "world"
	purgeAfter = 7 * 24 * time.Hour
	purgeBatch = 500
	purgeEvery = time.Hour
)

// RunPurge deletes ended World markets every hour until ctx ends, whether or not the sync itself is on.
func (s *Syncer) RunPurge(ctx context.Context) {
	loop := worker.Loop{Name: "market-purge", Every: purgeEvery, MaxBackoff: 6 * time.Hour, Log: s.log}
	loop.Run(ctx, func(ctx context.Context) error {
		_, _, err := s.PurgeOnce(ctx)
		return err
	})
}

// PurgeOnce deletes every World market the sync delisted more than a week ago, with its app rows, if no sync is running, and reports how many markets it deleted and whether it ran.
func (s *Syncer) PurgeOnce(ctx context.Context) (int, bool, error) {
	var purged int
	ran, err := lock.TryAdvisory(ctx, s.db, lockName, func(ctx context.Context) error {
		cutoff := s.now().UTC().Add(-purgeAfter)
		for {
			ids, err := endedMarkets(ctx, s.db, purgeVenue, cutoff, purgeBatch)
			if err != nil || len(ids) == 0 {
				return err
			}
			if err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
				return deleteMarkets(ctx, tx, ids)
			}); err != nil {
				return err
			}
			purged += len(ids)
			if len(ids) < purgeBatch {
				return nil
			}
		}
	})
	if purged > 0 {
		s.log.Info("ended World markets purged", zap.Int("markets", purged))
	}
	return purged, ran, err
}
