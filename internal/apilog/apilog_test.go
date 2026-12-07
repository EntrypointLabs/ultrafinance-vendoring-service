// Tests for the apilog package: filter and range checks, the zero-filled daily series, the recorder never
// blocking or logging callers without a key, and, against a real Postgres when one is set, that repeated
// writes keep one row, that lists page and filter, that daily totals add up, and that the retention worker
// deletes only old rows, in batches, on one replica at a time, and stops cleanly.

package apilog

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/lock"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// TestFilterOf checks that status classes and path prefixes are read and unknown classes refused.
func TestFilterOf(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		query   string
		want    logFilter
		wantErr bool
	}{
		{"", logFilter{}, false},
		{"status=4xx&path=/v1/ref", logFilter{MinStatus: 400, PathPrefix: "/v1/ref"}, false},
		{"status=5xx", logFilter{MinStatus: 500}, false},
		{"status=404", logFilter{}, true},
	}
	for _, tc := range cases {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/logs?"+tc.query, nil)
		got, err := filterOf(c)
		if tc.wantErr {
			require.Error(t, err, tc.query)
			continue
		}
		require.NoError(t, err, tc.query)
		require.Equal(t, tc.want, got, tc.query)
	}
}

// TestFillDays checks that every day of the range is present, empty days are zero and the error rate is server errors over requests.
func TestFillDays(t *testing.T) {
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rows := []dayRow{{Day: from.AddDate(0, 0, 2), Requests: 4, ClientErrors: 1, ServerErrors: 1, P50US: 2500}}
	out := fillDays("7d", from, 7, rows)
	require.Len(t, out.Days, 7)
	require.Equal(t, "2026-12-01", out.From)
	require.Equal(t, "2026-12-07", out.To)
	require.Equal(t, dayResponse{Date: "2026-12-01"}, out.Days[0])
	require.Equal(t, dayResponse{Date: "2026-12-03", Requests: 4, ClientErrors: 1, ServerErrors: 1, ErrorRate: 0.25, P50LatencyMS: 2.5}, out.Days[2])
}

// TestEnqueueNeverBlocks checks that a full queue drops rows instead of waiting.
func TestEnqueueNeverBlocks(t *testing.T) {
	r := NewRecorder(nil, zap.NewNop(), 1)
	r.enqueue(model.APIRequestLog{RequestID: "a"})
	r.enqueue(model.APIRequestLog{RequestID: "b"})
	require.Len(t, r.queue, 1)
}

// TestMiddlewareSkipsCallersWithoutKey checks that a request with no API key passes untouched and queues nothing.
func TestMiddlewareSkipsCallersWithoutKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := NewRecorder(nil, zap.NewNop(), 10)
	e := gin.New()
	e.GET("/v1/ping", r.Middleware(), func(c *gin.Context) { c.Status(http.StatusTeapot) })
	w := httptest.NewRecorder()
	e.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/ping", nil))
	require.Equal(t, http.StatusTeapot, w.Code)
	require.Empty(t, r.queue)
}

// TestStoreAndRead checks against Postgres that repeats keep one row, lists filter and page, and daily totals add up.
func TestStoreAndRead(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	app := testdb.App(t, db, testdb.Organization(t, db))
	now := store.Now()
	row := func(requestID, path string, status int, latency int64) model.APIRequestLog {
		return model.APIRequestLog{
			AppID: app.AppID, ID: store.NewID(), RequestID: requestID, APIKeyID: uuid.New(), KeyID: "uf_sk_test_abcdefghijklmnop",
			Method: http.MethodGet, Path: path, Status: status, LatencyUS: latency, CreatedAt: now,
		}
	}
	first := []model.APIRequestLog{row("r1", "/v1/referrals", 200, 1000), row("r2", "/v1/referrals/x", 404, 2000), row("r3", "/v1/customers", 500, 3000)}
	require.NoError(t, insertLogs(ctx, db.DB, first))
	require.NoError(t, insertLogs(ctx, db.DB, []model.APIRequestLog{row("r1", "/v1/referrals", 200, 1000)}))

	all, err := listLogs(ctx, db.DB, app.AppID, logFilter{}, store.Page{Limit: 10})
	require.NoError(t, err)
	require.Len(t, all, 3)
	require.Equal(t, "r3", all[0].RequestID)

	page, err := listLogs(ctx, db.DB, app.AppID, logFilter{}, store.Page{Limit: 1})
	require.NoError(t, err)
	require.Len(t, page, 2)
	next, err := listLogs(ctx, db.DB, app.AppID, logFilter{}, store.Page{Limit: 1, After: page[0].ID})
	require.NoError(t, err)
	require.Equal(t, "r2", next[0].RequestID)

	clientErrors, err := listLogs(ctx, db.DB, app.AppID, logFilter{MinStatus: 400}, store.Page{Limit: 10})
	require.NoError(t, err)
	require.Len(t, clientErrors, 1)
	referrals, err := listLogs(ctx, db.DB, app.AppID, logFilter{PathPrefix: "/v1/referrals"}, store.Page{Limit: 10})
	require.NoError(t, err)
	require.Len(t, referrals, 2)

	out, err := (&service{db: db.DB}).analytics(ctx, app.AppID, "7d", now)
	require.NoError(t, err)
	require.Len(t, out.Days, 7)
	today := out.Days[6]
	require.Equal(t, int64(3), today.Requests)
	require.Equal(t, int64(1), today.ClientErrors)
	require.Equal(t, int64(1), today.ServerErrors)
	require.InDelta(t, 2.0, today.P50LatencyMS, 0.001)
}

// seedLogs inserts count request logs for the app, all made at the given time.
func seedLogs(t *testing.T, db *bun.DB, appID int, prefix string, count int, at time.Time) {
	t.Helper()
	rows := make([]model.APIRequestLog, 0, count)
	for i := range count {
		rows = append(rows, model.APIRequestLog{
			AppID: appID, ID: store.NewID(), RequestID: fmt.Sprintf("%s-%d", prefix, i), APIKeyID: uuid.New(), KeyID: "uf_sk_test_abcdefghijklmnop",
			Method: http.MethodGet, Path: "/v1/ping", Status: 200, LatencyUS: 1, CreatedAt: at.Add(time.Duration(i) * time.Second),
		})
	}
	require.NoError(t, insertLogs(context.Background(), db, rows))
}

// countLogs returns how many request logs are stored in all.
func countLogs(t *testing.T, db *bun.DB) int {
	t.Helper()
	n, err := db.NewSelect().Model((*model.APIRequestLog)(nil)).Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// TestRetentionDeletesOldRowsInBatches checks that a run deletes every row older than the retention, a batch at a time and oldest first, and keeps the recent ones.
func TestRetentionDeletesOldRowsInBatches(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	app := testdb.App(t, db, testdb.Organization(t, db))
	now := store.Now()
	seedLogs(t, db.DB, app.AppID, "old", 7, now.AddDate(0, 0, -40))
	seedLogs(t, db.DB, app.AppID, "new", 3, now.AddDate(0, 0, -1))

	n, err := deleteOldLogs(ctx, db.DB, now.AddDate(0, 0, -30), 2)
	require.NoError(t, err)
	require.Equal(t, int64(2), n)
	left, err := listLogs(ctx, db.DB, app.AppID, logFilter{}, store.Page{Limit: 100})
	require.NoError(t, err)
	ids := make([]string, 0, len(left))
	for _, r := range left {
		ids = append(ids, r.RequestID)
	}
	require.NotContains(t, ids, "old-0")
	require.NotContains(t, ids, "old-1")
	require.Contains(t, ids, "old-2")

	p := NewPruner(db.DB, zap.NewNop(), RetentionConfig{Keep: 30 * 24 * time.Hour, Batch: 2, Pause: time.Millisecond})
	deleted, ran, err := p.RunOnce(ctx)
	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, int64(5), deleted)
	require.Equal(t, 3, countLogs(t, db.DB))

	deleted, ran, err = p.RunOnce(ctx)
	require.NoError(t, err)
	require.True(t, ran)
	require.Zero(t, deleted)
	require.Equal(t, 3, countLogs(t, db.DB))
}

// TestRetentionRunsOnOneReplica checks that while one replica holds the retention lock another one deletes nothing.
func TestRetentionRunsOnOneReplica(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	app := testdb.App(t, db, testdb.Organization(t, db))
	seedLogs(t, db.DB, app.AppID, "old", 4, store.Now().AddDate(0, 0, -40))
	cfg := RetentionConfig{Keep: 30 * 24 * time.Hour, Batch: 10, Pause: time.Millisecond}
	first, second := NewPruner(db.DB, zap.NewNop(), cfg), NewPruner(db.DB, zap.NewNop(), cfg)

	held, err := lock.TryAdvisory(ctx, db.DB, retentionLock, func(ctx context.Context) error {
		deleted, ran, err := second.RunOnce(ctx)
		require.NoError(t, err)
		require.False(t, ran)
		require.Zero(t, deleted)
		return nil
	})
	require.NoError(t, err)
	require.True(t, held)
	require.Equal(t, 4, countLogs(t, db.DB))

	deleted, ran, err := first.RunOnce(ctx)
	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, int64(4), deleted)
}

// TestRetentionStopsCleanly checks that stopping during the pause between batches ends the run at once and frees the lock, and that Run returns when stopped.
func TestRetentionStopsCleanly(t *testing.T) {
	db := testdb.New(t)
	app := testdb.App(t, db, testdb.Organization(t, db))
	seedLogs(t, db.DB, app.AppID, "old", 5, store.Now().AddDate(0, 0, -40))
	p := NewPruner(db.DB, zap.NewNop(), RetentionConfig{Keep: 30 * 24 * time.Hour, Batch: 1, Pause: time.Hour})

	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		deleted int64
		ran     bool
		err     error
	}
	done := make(chan result, 1)
	go func() {
		deleted, ran, err := p.RunOnce(ctx)
		done <- result{deleted, ran, err}
	}()
	require.Eventually(t, func() bool { return countLogs(t, db.DB) == 4 }, 10*time.Second, 10*time.Millisecond)
	cancel()
	select {
	case got := <-done:
		require.True(t, got.ran)
		require.Equal(t, int64(1), got.deleted)
		require.True(t, errors.Is(got.err, context.Canceled))
	case <-time.After(5 * time.Second):
		t.Fatal("RunOnce did not stop after cancel")
	}
	free, err := lock.TryAdvisory(context.Background(), db.DB, retentionLock, func(context.Context) error { return nil })
	require.NoError(t, err)
	require.True(t, free)

	loopCtx, stop := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		NewPruner(db.DB, zap.NewNop(), RetentionConfig{Every: time.Hour}).Run(loopCtx)
	}()
	stop()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
