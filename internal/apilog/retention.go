// Deletes request logs older than the retention period. One replica at a time does it, the one holding a Postgres
// advisory lock, on a worker loop. Rows go in small batches, oldest first, with a short pause between batches, so
// no delete holds its locks for long. Stopping ends the run between two batches; the lock is always freed.

package apilog

import (
	"context"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/lock"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/uptrace/bun"
	"go.uber.org/zap"
)

// These are the advisory lock name and the defaults used when a RetentionConfig field is left at zero.
const (
	retentionLock         = "apilog-retention"
	defaultRetention      = 30 * 24 * time.Hour
	defaultDeleteBatch    = 5000
	defaultDeletePause    = 100 * time.Millisecond
	defaultRetentionEvery = time.Hour
	retentionMaxBackoff   = 6 * time.Hour
)

// RetentionConfig holds how long logs are kept, how many rows one delete removes, the pause between deletes and how often a run starts.
type RetentionConfig struct {
	Keep  time.Duration
	Batch int
	Pause time.Duration
	Every time.Duration
}

// withDefaults fills every zero field with its default.
func (c RetentionConfig) withDefaults() RetentionConfig {
	if c.Keep <= 0 {
		c.Keep = defaultRetention
	}
	if c.Batch <= 0 {
		c.Batch = defaultDeleteBatch
	}
	if c.Pause <= 0 {
		c.Pause = defaultDeletePause
	}
	if c.Every <= 0 {
		c.Every = defaultRetentionEvery
	}
	return c
}

// Pruner deletes request logs older than the retention period; every replica may run one, but only one deletes at a time.
type Pruner struct {
	db  *bun.DB
	log *zap.Logger
	cfg RetentionConfig
	now func() time.Time
}

// NewPruner returns a pruner deleting old rows through db with the given settings.
func NewPruner(db *bun.DB, log *zap.Logger, cfg RetentionConfig) *Pruner {
	return &Pruner{db: db, log: log, cfg: cfg.withDefaults(), now: time.Now}
}

// Run deletes old rows every Every until ctx ends.
func (p *Pruner) Run(ctx context.Context) {
	loop := worker.Loop{Name: "api-log-retention", Every: p.cfg.Every, MaxBackoff: retentionMaxBackoff, Log: p.log}
	loop.Run(ctx, func(ctx context.Context) error {
		_, _, err := p.RunOnce(ctx)
		return err
	})
}

// RunOnce deletes every row older than the retention period, batch by batch, if no other replica is doing it, and reports how many rows it deleted and whether it ran.
func (p *Pruner) RunOnce(ctx context.Context) (int64, bool, error) {
	var deleted int64
	ran, err := lock.TryAdvisory(ctx, p.db, retentionLock, func(ctx context.Context) error {
		cutoff := p.now().UTC().Add(-p.cfg.Keep)
		for {
			n, err := deleteOldLogs(ctx, p.db, cutoff, p.cfg.Batch)
			deleted += n
			if err != nil || n < int64(p.cfg.Batch) {
				return err
			}
			if err := pause(ctx, p.cfg.Pause); err != nil {
				return err
			}
		}
	})
	if deleted > 0 {
		p.log.Info("old api request logs deleted", zap.Int64("rows", deleted))
	}
	return deleted, ran, err
}

// pause waits for d, or returns the context's error as soon as ctx ends.
func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
