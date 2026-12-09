// Tests the console email queue against a real Postgres with the kit's in-memory sender: one row per name and key,
// the right people, exactly one email per person however often the worker runs, a failed send tried again under
// the same key, replicas draining one queue once, and a row with nobody to email parked after its last attempt.

package notice

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// newWorker returns a worker on db that sends through an in-memory sender, and that sender.
func newWorker(t *testing.T, db *postgres.DB) (*Mailer, *email.MemorySender) {
	t.Helper()
	sender := email.NewMemorySender()
	mailer, err := email.NewMailer(sender, email.Config{AppURL: "https://platform.ultrafinance.xyz"})
	require.NoError(t, err)
	return NewMailer(db.DB, mailer, zap.NewNop()), sender
}

// rows returns every queued email, oldest first.
func rows(t *testing.T, db *postgres.DB) []model.ConsoleEmail {
	t.Helper()
	var out []model.ConsoleEmail
	require.NoError(t, db.NewSelect().Model(&out).Order("id").Scan(context.Background()))
	return out
}

// makeDue lets every waiting row be claimed again now.
func makeDue(t *testing.T, db *postgres.DB) {
	t.Helper()
	_, err := db.NewUpdate().Model((*model.ConsoleEmail)(nil)).Set("available_at = now()").Where("done_at is null").Exec(context.Background())
	require.NoError(t, err)
}

// TestOwnersEmailedOnce checks an organization's email reaches each active owner once and nobody else, even when queued and sent again.
func TestOwnersEmailedOnce(t *testing.T) {
	db, ctx := testdb.New(t), context.Background()
	org := testdb.Organization(t, db)
	first, second, admin := testdb.ConsoleUser(t, db), testdb.ConsoleUser(t, db), testdb.ConsoleUser(t, db)
	testdb.Member(t, db, org, first, RoleOwner)
	testdb.Member(t, db, org, second, RoleOwner)
	testdb.Member(t, db, org, admin, RoleAdmin)
	data := map[string]any{"Org": org.DisplayName, "LegalName": org.LegalName, "Country": "NG"}
	for range 2 {
		require.NoError(t, ToOwners(ctx, db, org.ID, email.BusinessVerified, "check-1", data))
	}
	require.Len(t, rows(t, db), 1)

	worker, sender := newWorker(t, db)
	for range 2 {
		_, err := worker.RunOnce(ctx)
		require.NoError(t, err)
	}
	sent := sender.Messages()
	require.Len(t, sent, 2)
	require.ElementsMatch(t, []string{first.Email, second.Email}, []string{sent[0].To, sent[1].To})
	require.NotEqual(t, sent[0].IdempotencyKey, sent[1].IdempotencyKey)
	require.Equal(t, org.DisplayName+" is verified", sent[0].Subject)
	require.Contains(t, sent[0].From, "notifications@")
	require.Contains(t, sent[0].Text, "Test Org Ltd")
	require.Contains(t, sent[0].HTML, `href="https://platform.ultrafinance.xyz"`)
	require.NotNil(t, rows(t, db)[0].DoneAt)
}

// TestFailedSendRetriesUnderSameKey checks a send the provider refused is tried again later and still emails the person once.
func TestFailedSendRetriesUnderSameKey(t *testing.T) {
	db, ctx := testdb.New(t), context.Background()
	user := testdb.ConsoleUser(t, db)
	data := map[string]any{"Device": "Chrome on macOS", "IP": "192.0.2.7"}
	require.NoError(t, ToUser(ctx, db, user.ID, email.NewSignIn, "session-1", data))
	worker, sender := newWorker(t, db)
	sender.FailWith(email.ErrUnavailable)
	n, err := worker.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	failed := rows(t, db)[0]
	require.Nil(t, failed.DoneAt)
	require.Contains(t, *failed.LastError, "provider unavailable")
	require.True(t, failed.AvailableAt.After(time.Now()))
	n, err = worker.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, n)

	sender.FailWith(nil)
	makeDue(t, db)
	for range 2 {
		_, err = worker.RunOnce(ctx)
		require.NoError(t, err)
	}
	sent := sender.Messages()
	require.Len(t, sent, 1)
	require.Equal(t, user.Email, sent[0].To)
	require.Equal(t, "console_email:"+failed.ID.String()+":"+user.ID.String(), sent[0].IdempotencyKey)
	require.Contains(t, sent[0].From, "security@")
	require.NotNil(t, rows(t, db)[0].DoneAt)
}

// TestReplicasSendOnce checks several workers draining one queue at the same time email each person once.
func TestReplicasSendOnce(t *testing.T) {
	db, ctx := testdb.New(t), context.Background()
	const emails = 12
	for i := range emails {
		user := testdb.ConsoleUser(t, db)
		require.NoError(t, ToUser(ctx, db, user.ID, email.NewSignIn, user.ID.String(), map[string]any{"Device": "Safari on iPhone", "N": i}))
	}
	worker, sender := newWorker(t, db)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() {
			for range emails {
				_, err := worker.RunOnce(ctx)
				errs[i] = errors.Join(errs[i], err)
			}
		})
	}
	wg.Wait()
	require.NoError(t, errors.Join(errs...))
	require.Len(t, sender.Messages(), emails)
}

// TestNobodyToEmailIsParked checks a row whose organization has no active owner is retried and parked after its last attempt.
func TestNobodyToEmailIsParked(t *testing.T) {
	db, ctx := testdb.New(t), context.Background()
	org := testdb.Organization(t, db)
	require.NoError(t, ToOwners(ctx, db, org.ID, email.BusinessVerified, "check-1", map[string]any{"Org": org.DisplayName}))
	worker, sender := newWorker(t, db)
	for range mailMaxAttempts {
		makeDue(t, db)
		_, err := worker.RunOnce(ctx)
		require.NoError(t, err)
	}
	parked := rows(t, db)[0]
	require.NotNil(t, parked.FailedAt)
	require.Nil(t, parked.DoneAt)
	require.Contains(t, *parked.LastError, "gave up")
	require.Empty(t, sender.Messages())
	makeDue(t, db)
	n, err := worker.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, n)
}
