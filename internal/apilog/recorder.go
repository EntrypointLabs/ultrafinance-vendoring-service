// The hook that logs each /v1 request. The middleware runs first on the group, lets the request through, then
// reads the app and key the sign-in check saved and queues one row without waiting. Run drains the queue in
// batches, writes them in the background and flushes what is left when it stops. A full queue drops the row.

package apilog

import (
	"context"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/logger"
	"github.com/gin-gonic/gin"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the queue size, the largest batch written at once, how often a part batch is written and how long the last write may take.
const (
	DefaultQueue  = 10_000
	maxBatch      = 500
	flushEvery    = time.Second
	finalFlushMax = 5 * time.Second
)

// Recorder queues one row per API request and writes the rows to the database in the background.
type Recorder struct {
	db    bun.IDB
	log   *zap.Logger
	queue chan model.APIRequestLog
}

// NewRecorder returns a recorder whose queue holds up to size rows waiting to be written.
func NewRecorder(db bun.IDB, log *zap.Logger, size int) *Recorder {
	return &Recorder{db: db, log: log, queue: make(chan model.APIRequestLog, size)}
}

// Middleware returns the hook that queues a row for each request an API key sent, after the reply is ready.
func (r *Recorder) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := store.Now()
		c.Next()
		caller, ok := authn.Key(c)
		if !ok {
			return
		}
		requestID := logger.RequestIDFromContext(c.Request.Context())
		if requestID == "" {
			return
		}
		ip := c.ClientIP()
		row := model.APIRequestLog{
			AppID: caller.App.AppID, ID: store.NewID(), RequestID: requestID, APIKeyID: caller.Key.ID,
			KeyID: caller.Key.KeyID, Method: c.Request.Method, Path: c.Request.URL.Path, Route: c.FullPath(),
			Status: c.Writer.Status(), LatencyUS: time.Since(start).Microseconds(), CreatedAt: start,
		}
		if ip != "" {
			row.ClientIP = &ip
		}
		r.enqueue(row)
	}
}

// enqueue adds a row to the queue, or drops it with a warning when the queue is full.
func (r *Recorder) enqueue(row model.APIRequestLog) {
	select {
	case r.queue <- row:
	default:
		r.log.Warn("apilog: queue full, request log dropped", zap.String("request_id", row.RequestID))
	}
}

// Run writes queued rows in batches until ctx ends, then writes whatever is still queued.
func (r *Recorder) Run(ctx context.Context) {
	ticker := time.NewTicker(flushEvery)
	defer ticker.Stop()
	batch := make([]model.APIRequestLog, 0, maxBatch)
	for {
		select {
		case row := <-r.queue:
			batch = append(batch, row)
			if len(batch) >= maxBatch {
				batch = r.flush(ctx, batch)
			}
		case <-ticker.C:
			batch = r.flush(ctx, batch)
		case <-ctx.Done():
			r.drain(batch)
			return
		}
	}
}

// drain writes the batch in hand and every row still queued, on a short context of its own.
func (r *Recorder) drain(batch []model.APIRequestLog) {
	ctx, cancel := context.WithTimeout(context.Background(), finalFlushMax)
	defer cancel()
	for {
		select {
		case row := <-r.queue:
			batch = append(batch, row)
			if len(batch) >= maxBatch {
				batch = r.flush(ctx, batch)
			}
		default:
			r.flush(ctx, batch)
			return
		}
	}
}

// flush writes a batch, logs a failure instead of retrying, and returns the emptied batch.
func (r *Recorder) flush(ctx context.Context, batch []model.APIRequestLog) []model.APIRequestLog {
	if len(batch) == 0 {
		return batch
	}
	if err := insertLogs(ctx, r.db, batch); err != nil {
		r.log.Warn("apilog: writing request logs failed", zap.Int("rows", len(batch)), zap.Error(err))
	}
	return batch[:0]
}
