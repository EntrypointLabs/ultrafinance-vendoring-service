// Tests the dispatcher against a real Postgres: signed delivery, retries that skip endpoints already served,
// unread topics left alone while fresh and closed once stale, giving up, owner and event emails, failing endpoints
// turned off once, the private address guard, replicas draining one outbox exactly once, a slow batch keeping
// its later rows from other replicas, and shutdown finishing the current row and handing back the rest.

package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// plainSecret is the signing secret every test endpoint uses.
const plainSecret = "whsec_testsecret"

// fixture holds one app with an owner, a sealer and a dispatcher factory for a test.
type fixture struct {
	db     *postgres.DB
	sealer *secret.LocalSealer
	app    model.App
	owner  model.ConsoleUser
	mail   *fakeMailer
}

// fakeMailer records every email it is asked to send.
type fakeMailer struct {
	mu   sync.Mutex
	sent []sentEmail
}

// sentEmail is one recorded email.
type sentEmail struct {
	to, key, name string
	data          map[string]any
}

// Send records the email and pretends it was sent.
func (m *fakeMailer) Send(_ context.Context, to, key, name string, data map[string]any, _ ...email.Attachment) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentEmail{to: to, key: key, name: name, data: data})
	return "msg-" + key, nil
}

// newFixture creates a database with one organization, one owner and one app.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	db := testdb.New(t)
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	sealer, err := secret.NewLocalSealer(base64.StdEncoding.EncodeToString(key))
	require.NoError(t, err)
	org := testdb.Organization(t, db)
	owner := testdb.ConsoleUser(t, db)
	testdb.Member(t, db, org, owner, roleOwner)
	return &fixture{db: db, sealer: sealer, app: testdb.App(t, db, org), owner: owner, mail: &fakeMailer{}}
}

// dispatcher returns a dispatcher whose requests may reach the local test server.
func (f *fixture) dispatcher(cfg Config) *Dispatcher {
	d := New(f.db.DB, f.sealer, f.mail, zap.NewNop(), cfg)
	insecure := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	d.sender = &sender{client: &http.Client{Timeout: 5 * time.Second, Transport: insecure}}
	return d
}

// endpoint stores an active endpoint for the app subscribed to events.
func (f *fixture) endpoint(t *testing.T, url string, events ...string) model.WebhookEndpoint {
	t.Helper()
	sealed, ref, err := f.sealer.Seal([]byte(plainSecret))
	require.NoError(t, err)
	row := model.WebhookEndpoint{
		AppID: f.app.AppID, ID: uuid.Must(uuid.NewV7()), URL: url, Events: events,
		SecretEnc: sealed, KMSKeyRef: ref, CreatedBy: f.owner.ID,
	}
	_, err = f.db.NewInsert().Model(&row).Exec(context.Background())
	require.NoError(t, err)
	return row
}

// enqueue queues one event for the app and returns its row.
func (f *fixture) enqueue(t *testing.T, topic, dedupe string, payload any) model.Outbox {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, outbox.Enqueue(ctx, f.db.DB, f.app.AppID, topic, dedupe, payload))
	return f.row(t, topic, dedupe)
}

// row reads one outbox row back by topic and dedupe key.
func (f *fixture) row(t *testing.T, topic, dedupe string) model.Outbox {
	t.Helper()
	var row model.Outbox
	err := f.db.NewSelect().Model(&row).Where("app_id = ?", f.app.AppID).Where("topic = ?", topic).Where("dedupe_key = ?", dedupe).Scan(context.Background())
	require.NoError(t, err)
	return row
}

// makeDue moves every unfinished row's next try to now.
func (f *fixture) makeDue(t *testing.T) {
	t.Helper()
	_, err := f.db.ExecContext(context.Background(), "update outbox set available_at = now() - interval '1 second' where done_at is null")
	require.NoError(t, err)
}

// deliveries counts the recorded attempts for one endpoint.
func (f *fixture) deliveries(t *testing.T, endpointID uuid.UUID) []model.WebhookDelivery {
	t.Helper()
	var rows []model.WebhookDelivery
	err := f.db.NewSelect().Model(&rows).Where("webhook_endpoint_id = ?", endpointID).Order("attempt").Scan(context.Background())
	require.NoError(t, err)
	return rows
}

// TestSignedDelivery checks one event is posted with its id, type and a signature the receiver can check, and unknown topics stay queued.
func TestSignedDelivery(t *testing.T) {
	f := newFixture(t)
	var got http.Header
	var body []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	hook := f.endpoint(t, srv.URL, "deposit.credited")
	event := f.enqueue(t, "deposit.credited", "t1", map[string]string{"amount": "2500000"})
	other := f.enqueue(t, "wallet.internal_job", "j1", map[string]string{})

	n, err := f.dispatcher(Config{}).RunOnce(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, n)

	require.Equal(t, event.ID.String(), got.Get(HeaderEventID))
	require.Equal(t, "deposit.credited", got.Get(HeaderEventType))
	parts := strings.Split(got.Get(HeaderSignature), ",")
	require.Len(t, parts, 2)
	ts := strings.TrimPrefix(parts[0], "t=")
	mac := hmac.New(sha256.New, []byte(plainSecret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	require.Equal(t, "v1="+hex.EncodeToString(mac.Sum(nil)), parts[1])
	require.Contains(t, string(body), `"amount":"2500000"`)

	require.NotNil(t, f.row(t, "deposit.credited", "t1").DoneAt)
	untouched := f.row(t, "wallet.internal_job", "j1")
	require.Nil(t, untouched.DoneAt)
	require.Zero(t, untouched.Attempts)
	require.Equal(t, other.ID, untouched.ID)
	attempts := f.deliveries(t, hook.ID)
	require.Len(t, attempts, 1)
	require.Equal(t, http.StatusNoContent, *attempts[0].ResponseCode)
}

// TestRetrySkipsServedEndpoints checks a failed endpoint is tried again while one that already answered 2xx is not.
func TestRetrySkipsServedEndpoints(t *testing.T) {
	f := newFixture(t)
	var goodHits, badHits atomic.Int32
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { goodHits.Add(1) }))
	defer good.Close()
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if badHits.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer bad.Close()
	goodHook := f.endpoint(t, good.URL, "*")
	badHook := f.endpoint(t, bad.URL, "payout.completed")
	f.enqueue(t, "payout.completed", "p1", map[string]string{"id": "p1"})
	d := f.dispatcher(Config{})

	_, err := d.RunOnce(context.Background())
	require.NoError(t, err)
	row := f.row(t, "payout.completed", "p1")
	require.Nil(t, row.DoneAt)
	require.True(t, row.AvailableAt.After(time.Now()))

	f.makeDue(t)
	_, err = d.RunOnce(context.Background())
	require.NoError(t, err)
	require.NotNil(t, f.row(t, "payout.completed", "p1").DoneAt)
	require.EqualValues(t, 1, goodHits.Load())
	require.EqualValues(t, 2, badHits.Load())
	require.Len(t, f.deliveries(t, goodHook.ID), 1)
	badAttempts := f.deliveries(t, badHook.ID)
	require.Len(t, badAttempts, 2)
	require.Equal(t, 2, badAttempts[1].Attempt)

	var hook model.WebhookEndpoint
	require.NoError(t, f.db.NewSelect().Model(&hook).Where("id = ?", badHook.ID).Scan(context.Background()))
	require.Zero(t, hook.FailureStreak)
	require.NotNil(t, hook.LastFailureAt)
}

// TestGivesUp checks a row that keeps failing is closed after the attempt limit with its error kept.
func TestGivesUp(t *testing.T) {
	f := newFixture(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer srv.Close()
	f.endpoint(t, srv.URL, "*")
	f.enqueue(t, "allocation.failed", "a1", map[string]string{})
	d := f.dispatcher(Config{MaxAttempts: 2})
	for range 2 {
		_, _ = d.RunOnce(context.Background())
		f.makeDue(t)
	}
	row := f.row(t, "allocation.failed", "a1")
	require.NotNil(t, row.DoneAt)
	require.NotNil(t, row.LastError)
	require.Contains(t, *row.LastError, "gave up")
}

// TestOwnerEmail checks a new payout destination is emailed once to each active owner and not to other members.
func TestOwnerEmail(t *testing.T) {
	f := newFixture(t)
	var org model.Organization
	require.NoError(t, f.db.NewSelect().Model(&org).Where("id = ?", f.app.OrganizationID).Scan(context.Background()))
	second := testdb.ConsoleUser(t, f.db)
	testdb.Member(t, f.db, org, second, roleOwner)
	admin := testdb.ConsoleUser(t, f.db)
	testdb.Member(t, f.db, org, admin, "admin")
	address, chain := "0xabc", "base"
	f.enqueue(t, TopicPayoutDestinationAdded, "d1", destinationEvent{
		ID: uuid.New(), Kind: "usdc", Label: "Treasury", Address: &address, ChainID: &chain,
		ActiveFrom: time.Now().Add(24 * time.Hour), CreatedAt: time.Now(),
	})
	d := f.dispatcher(Config{})
	_, err := d.RunOnce(context.Background())
	require.NoError(t, err)

	require.Len(t, f.mail.sent, 2)
	recipients := []string{f.mail.sent[0].to, f.mail.sent[1].to}
	require.ElementsMatch(t, []string{f.owner.Email, second.Email}, recipients)
	require.NotEqual(t, f.mail.sent[0].key, f.mail.sent[1].key)
	require.Equal(t, email.PayoutDestinationAdded, f.mail.sent[0].name)
	require.Contains(t, f.mail.sent[0].data["Destination"], "0xabc on base")
	require.NotNil(t, f.row(t, TopicPayoutDestinationAdded, "d1").DoneAt)

	rendered, err := email.Render(email.Config{}, email.PayoutDestinationAdded, f.mail.sent[0].data)
	require.NoError(t, err)
	require.Contains(t, rendered.Subject, f.app.Name)
}

// TestAccessChangeEmail checks a change to an app's trusted networks or websites is emailed once to each active
// owner, naming who changed it, even with several replicas draining the outbox, and never to admins.
func TestAccessChangeEmail(t *testing.T) {
	f := newFixture(t)
	var org model.Organization
	require.NoError(t, f.db.NewSelect().Model(&org).Where("id = ?", f.app.OrganizationID).Scan(context.Background()))
	admin := testdb.ConsoleUser(t, f.db)
	testdb.Member(t, f.db, org, admin, roleAdmin)
	f.enqueue(t, credential.AccessEmailTopic, "a1", credential.AccessEvent{
		AppID: f.app.PublicID, AllowedIPs: []string{"203.0.113.0/24"}, AllowedOrigins: []string{},
		ActorType: audit.ActorConsoleUser, ActorID: admin.ID.String(), ChangedAt: time.Now(),
	})
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.dispatcher(Config{}).RunOnce(context.Background())
			assert.NoError(t, err)
		}()
	}
	wg.Wait()

	require.Len(t, f.mail.sent, 1)
	sent := f.mail.sent[0]
	require.Equal(t, f.owner.Email, sent.to)
	require.Equal(t, email.AppAccessChanged, sent.name)
	require.Equal(t, admin.Email, sent.data["By"])
	require.Equal(t, "203.0.113.0/24", sent.data["Networks"])
	require.Equal(t, "Any (no limit)", sent.data["Websites"])
	require.NotNil(t, f.row(t, credential.AccessEmailTopic, "a1").DoneAt)
	rendered, err := email.Render(email.Config{}, email.AppAccessChanged, sent.data)
	require.NoError(t, err)
	require.Contains(t, rendered.Subject, f.app.Name)
	require.Contains(t, rendered.HTML, "/settings/access")
}

// TestTradingFeeEmail checks that a saved trading fee emails each owner once, with the fee written as a percentage.
func TestTradingFeeEmail(t *testing.T) {
	f := newFixture(t)
	f.enqueue(t, credential.TradingFeeEmailTopic, "f1", credential.TradingFeeEvent{
		AppID: f.app.PublicID, Version: 2, PerpFeeTenthBps: 25, SpotFeeTenthBps: 1000, EffectiveAt: time.Now(),
		ActorType: audit.ActorPlatformUser, ActorID: uuid.NewString(), ChangedAt: time.Now(),
	})
	_, err := f.dispatcher(Config{}).RunOnce(context.Background())
	require.NoError(t, err)
	_, err = f.dispatcher(Config{}).RunOnce(context.Background())
	require.NoError(t, err)

	require.Len(t, f.mail.sent, 1)
	sent := f.mail.sent[0]
	require.Equal(t, f.owner.Email, sent.to)
	require.Equal(t, email.AppTradingFeeChanged, sent.name)
	require.Equal(t, "0.025%", sent.data["Perps"])
	require.Equal(t, "1%", sent.data["Spot"])
	require.Equal(t, "UltraFinance", sent.data["By"])
	require.NotNil(t, f.row(t, credential.TradingFeeEmailTopic, "f1").DoneAt)
	rendered, err := email.Render(email.Config{}, email.AppTradingFeeChanged, sent.data)
	require.NoError(t, err)
	require.Contains(t, rendered.Subject, f.app.Name)
}

// TestReplicasDeliverOnce checks five dispatchers draining the same outbox at once post every event exactly once.
func TestReplicasDeliverOnce(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.Header.Get(HeaderEventID)]++
		mu.Unlock()
	}))
	defer srv.Close()
	f.endpoint(t, srv.URL, "*")
	const events = 40
	for i := range events {
		f.enqueue(t, "deposit.credited", uuid.NewString(), map[string]int{"n": i})
	}
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := f.dispatcher(Config{Batch: 3})
			for {
				n, err := d.RunOnce(context.Background())
				if err != nil {
					t.Error(err)
					return
				}
				if n == 0 {
					return
				}
			}
		}()
	}
	wg.Wait()
	require.Len(t, hits, events)
	for id, n := range hits {
		require.Equalf(t, 1, n, "event %s delivered %d times", id, n)
	}
	open, err := f.db.NewSelect().Model((*model.Outbox)(nil)).Where("done_at is null").Count(context.Background())
	require.NoError(t, err)
	require.Zero(t, open)
}

// TestClosesUnconsumed checks a stale row of a topic nobody reads is closed, while kept topics and fresh rows stay open.
func TestClosesUnconsumed(t *testing.T) {
	f := newFixture(t)
	f.enqueue(t, "app.capability_decided", "s1", map[string]string{})
	f.enqueue(t, "wallet.future_job", "k1", map[string]string{})
	f.enqueue(t, "app.capability_decided", "fresh", map[string]string{})
	_, err := f.db.ExecContext(context.Background(), "update outbox set created_at = now() - interval '2 hours' where dedupe_key in ('s1', 'k1')")
	require.NoError(t, err)

	_, err = f.dispatcher(Config{KeepTopics: []string{"wallet.future_job"}}).RunOnce(context.Background())
	require.NoError(t, err)

	closed := f.row(t, "app.capability_decided", "s1")
	require.NotNil(t, closed.DoneAt)
	require.Equal(t, errNoConsumer, *closed.LastError)
	require.Nil(t, f.row(t, "wallet.future_job", "k1").DoneAt)
	require.Nil(t, f.row(t, "app.capability_decided", "fresh").DoneAt)
}

// TestNewerEventsAreDelivered checks deallocation.failed and the customer, payout approval, app status, trader listed, product and business check events each reach an endpoint subscribed to them, once.
func TestNewerEventsAreDelivered(t *testing.T) {
	f := newFixture(t)
	events := []string{
		"deallocation.failed", credential.EventCustomerUpdated, credential.EventPayoutApprovalAsked, credential.EventPayoutApproved,
		credential.EventPayoutRejected, credential.EventAppStatusChanged, "copy.trader.listed", credential.EventAppProductRestricted, credential.EventAppProductRestored, credential.EventBusinessCheckChanged,
	}
	var mu sync.Mutex
	var got []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.Header.Get(HeaderEventType))
	}))
	defer srv.Close()
	f.endpoint(t, srv.URL, events...)
	for _, event := range events {
		require.Contains(t, credential.EventTypes(), event)
		f.enqueue(t, event, "d1", map[string]string{"id": "d1"})
		f.enqueue(t, event, "d1", map[string]string{"id": "d1"})
	}
	_, err := f.dispatcher(Config{Batch: 50}).RunOnce(context.Background())
	require.NoError(t, err)
	require.ElementsMatch(t, events, got)
	for _, event := range events {
		require.NotNil(t, f.row(t, event, "d1").DoneAt)
	}
}

// TestDisablesFailingEndpointOnce checks replicas failing one endpoint past the limit turn it off once and email owners and admins once.
func TestDisablesFailingEndpointOnce(t *testing.T) {
	f := newFixture(t)
	var org model.Organization
	require.NoError(t, f.db.NewSelect().Model(&org).Where("id = ?", f.app.OrganizationID).Scan(context.Background()))
	admin := testdb.ConsoleUser(t, f.db)
	testdb.Member(t, f.db, org, admin, roleAdmin)
	viewer := testdb.ConsoleUser(t, f.db)
	testdb.Member(t, f.db, org, viewer, "viewer")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer srv.Close()
	hook := f.endpoint(t, srv.URL, "*")
	const limit = 3
	for range 12 {
		f.enqueue(t, "deposit.credited", uuid.NewString(), map[string]string{})
	}

	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := f.dispatcher(Config{Batch: 2, DisableAfter: limit})
			for range 4 {
				if _, err := d.RunOnce(context.Background()); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()

	var got model.WebhookEndpoint
	require.NoError(t, f.db.NewSelect().Model(&got).Where("id = ?", hook.ID).Scan(context.Background()))
	require.Equal(t, endpointDisabled, got.Status)
	require.NotNil(t, got.DisabledAt)
	notices, err := f.db.NewSelect().Model((*model.Outbox)(nil)).Where("topic = ?", TopicEndpointDisabled).Count(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, notices)

	f.mail.mu.Lock()
	defer f.mail.mu.Unlock()
	var recipients []string
	for _, m := range f.mail.sent {
		require.Equal(t, email.WebhookEndpointDisabled, m.name)
		recipients = append(recipients, m.to)
	}
	require.ElementsMatch(t, []string{f.owner.Email, admin.Email}, recipients)
	rendered, err := email.Render(email.Config{}, email.WebhookEndpointDisabled, f.mail.sent[0].data)
	require.NoError(t, err)
	require.Contains(t, rendered.Subject, f.app.Name)
}

// TestRefusePrivate checks the dialer guard blocks local and private addresses and lets public ones through.
func TestRefusePrivate(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "10.1.2.3:443", "169.254.169.254:80", "[::1]:443", "100.64.0.1:443"} {
		require.ErrorIs(t, refusePrivate("tcp", addr, nil), errPrivateAddress, addr)
	}
	require.NoError(t, refusePrivate("tcp", "8.8.8.8:443", nil))
}

// TestBackoff checks the wait doubles per attempt and stops at six hours.
func TestBackoff(t *testing.T) {
	require.Equal(t, 30*time.Second, backoff(1))
	require.Equal(t, time.Minute, backoff(2))
	require.Equal(t, maxBackoff, backoff(30))
}

// TestSlowBatchKeepsLaterRows runs a batch longer than the lease and proves a second replica cannot take its later row mid-send.
func TestSlowBatchKeepsLaterRows(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.Header.Get(HeaderEventID)]++
		mu.Unlock()
		time.Sleep(700 * time.Millisecond)
	}))
	defer srv.Close()
	f.endpoint(t, srv.URL, "*")
	first := f.enqueue(t, "payout.completed", "s1", map[string]string{})
	second := f.enqueue(t, "payout.completed", "s2", map[string]string{})
	cfg := Config{Batch: 2, Lease: time.Second}
	done := make(chan error, 1)
	go func() {
		_, err := f.dispatcher(cfg).RunOnce(context.Background())
		done <- err
	}()
	time.Sleep(1200 * time.Millisecond)
	n, err := f.dispatcher(cfg).RunOnce(context.Background())
	require.NoError(t, err)
	require.Zero(t, n, "second replica claimed a row the first was still sending")
	require.NoError(t, <-done)
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, hits[first.ID.String()])
	require.Equal(t, 1, hits[second.ID.String()])
	require.NotNil(t, f.row(t, "payout.completed", "s2").DoneAt)
}

// TestShutdownSettlesCurrentRow stops the dispatcher mid-send and proves the attempt is recorded, the row finished and the unstarted row handed back.
func TestShutdownSettlesCurrentRow(t *testing.T) {
	f := newFixture(t)
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	hook := f.endpoint(t, srv.URL, "*")
	f.enqueue(t, "payout.completed", "c1", map[string]string{})
	f.enqueue(t, "payout.completed", "c2", map[string]string{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := f.dispatcher(Config{Batch: 2}).RunOnce(ctx)
		done <- err
	}()
	<-started
	cancel()
	require.NoError(t, <-done)

	attempts := f.deliveries(t, hook.ID)
	require.Len(t, attempts, 1)
	current := f.row(t, "payout.completed", "c1")
	require.Nil(t, current.LeasedUntil)
	require.Nil(t, current.DoneAt)
	require.NotNil(t, current.LastError)
	rest := f.row(t, "payout.completed", "c2")
	require.Nil(t, rest.LeasedUntil)
	require.Zero(t, rest.Attempts)
}

// TestTestPingAndResendSendOnce checks a test ping and a resend each reach only their endpoint once, even when it fails, and a replayed row sends nothing.
func TestTestPingAndResendSendOnce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var types []string
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		types = append(types, r.Header.Get(HeaderEventType))
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	hook := f.endpoint(t, srv.URL, "payout.completed")
	other := f.endpoint(t, srv.URL, "*")
	_, err := f.db.NewUpdate().Model((*model.WebhookEndpoint)(nil)).Set("status = ?", endpointDisabled).Where("id = ?", hook.ID).Exec(ctx)
	require.NoError(t, err)
	ping := f.enqueue(t, credential.TopicTestPing, "ping-1", credential.TestPingEvent{EndpointID: hook.ID, Message: "hi"})
	d := f.dispatcher(Config{})

	_, err = d.RunOnce(ctx)
	require.NoError(t, err)
	require.NotNil(t, f.row(t, credential.TopicTestPing, "ping-1").DoneAt)
	require.Len(t, f.deliveries(t, hook.ID), 1)
	require.Empty(t, f.deliveries(t, other.ID))

	event := f.enqueue(t, "payout.completed", "p1", map[string]string{"id": "p1"})
	_, err = f.db.NewUpdate().Model((*model.Outbox)(nil)).Set("done_at = now()").Where("id = ?", event.ID).Exec(ctx)
	require.NoError(t, err)
	f.enqueue(t, credential.TopicDeliveryResend, "resend-1", credential.ResendEvent{EndpointID: hook.ID, EventID: event.ID})
	_, err = d.RunOnce(ctx)
	require.NoError(t, err)
	_, err = f.db.NewUpdate().Model((*model.Outbox)(nil)).Set("done_at = null").Where("topic = ?", credential.TopicDeliveryResend).Exec(ctx)
	require.NoError(t, err)
	f.makeDue(t)
	_, err = d.RunOnce(ctx)
	require.NoError(t, err)

	attempts := f.deliveries(t, hook.ID)
	require.Len(t, attempts, 2)
	require.Equal(t, ping.ID, attempts[0].EventID)
	require.Equal(t, event.ID, attempts[1].EventID)
	require.EqualValues(t, 2, hits.Load())
	require.Equal(t, []string{credential.TopicTestPing, "payout.completed"}, types)
}

// TestTestEventSendsSampleAsItsType checks a test of one event type reaches only its endpoint, as that type, with the sample as data and marked as a test, while a real event is not marked.
func TestTestEventSendsSampleAsItsType(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var bodies []map[string]any
	var types []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		types = append(types, r.Header.Get(HeaderEventType))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	hook := f.endpoint(t, srv.URL, "deposit.credited")
	other := f.endpoint(t, srv.URL, "*")
	test := f.enqueue(t, credential.TopicTestEvent, "sample-1", credential.TestEvent{EndpointID: hook.ID, EventType: "deposit.credited", Data: json.RawMessage(`{"amount":"250000000"}`)})

	_, err := f.dispatcher(Config{}).RunOnce(ctx)
	require.NoError(t, err)
	require.NotNil(t, f.row(t, credential.TopicTestEvent, "sample-1").DoneAt)
	require.Empty(t, f.deliveries(t, other.ID))
	attempts := f.deliveries(t, hook.ID)
	require.Len(t, attempts, 1)
	require.Equal(t, test.ID, attempts[0].EventID)
	require.Equal(t, "deposit.credited", attempts[0].EventType)
	require.Equal(t, []string{"deposit.credited"}, types)
	require.Equal(t, true, bodies[0]["test"])
	require.Equal(t, "deposit.credited", bodies[0]["type"])
	require.Equal(t, map[string]any{"amount": "250000000"}, bodies[0]["data"])

	f.enqueue(t, "deposit.credited", "real-1", map[string]string{"amount": "1"})
	_, err = f.dispatcher(Config{}).RunOnce(ctx)
	require.NoError(t, err)
	require.Len(t, bodies, 3)
	for _, body := range bodies[1:] {
		require.NotContains(t, body, "test")
	}
}

// TestEventEmails checks each email topic sends the right email to the right people through the kit's in-memory sender, and that running the row again emails nobody twice.
func TestEventEmails(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var org model.Organization
	require.NoError(t, f.db.NewSelect().Model(&org).Where("id = ?", f.app.OrganizationID).Scan(ctx))
	admin, viewer := testdb.ConsoleUser(t, f.db), testdb.ConsoleUser(t, f.db)
	testdb.Member(t, f.db, org, admin, roleAdmin)
	testdb.Member(t, f.db, org, viewer, "viewer")
	owners, ownersAndAdmins := []string{f.owner.Email}, []string{f.owner.Email, admin.Email}
	console := audit.Actor{Type: audit.ActorConsoleUser, ID: f.owner.ID.String()}
	staff := audit.Actor{Type: audit.ActorPlatformUser, ID: uuid.NewString()}
	at := time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	pausedAt := at.Add(-90 * time.Minute)
	leverage := decimal.NewFromInt(20)
	app := f.app.Name
	tests := []struct {
		topic   string
		payload any
		subject string
		to      []string
		from    string
		link    string
		text    []string
	}{
		{
			topic:   credential.KeyCreatedEmailTopic,
			payload: credential.KeyEmail{KeyID: "uf_sk_live_abcdefghijklmnop", Label: "Backend", Scopes: []string{"customers:read", "payouts:write"}, ActorType: console.Type, ActorID: console.ID, At: at},
			subject: "A secret API key was created for " + app, to: ownersAndAdmins, from: "security@", link: "/keys",
			text: []string{"uf_sk_live_abcdefghijklmnop", "Backend", "customers:read, payouts:write", "Any (no limit)", f.owner.Email, "9 Dec 2026, 10:30 UTC"},
		},
		{
			topic:   credential.KeyRevokedEmailTopic,
			payload: credential.KeyEmail{KeyID: "uf_sk_live_abcdefghijklmnop", Label: "Backend", ActorType: console.Type, ActorID: console.ID, Reason: "leaked in a log", At: at},
			subject: "A secret API key was revoked for " + app, to: ownersAndAdmins, from: "security@", link: "/keys",
			text: []string{"uf_sk_live_abcdefghijklmnop", "leaked in a log", f.owner.Email},
		},
		{
			topic:   credential.SigningPausedEmailTopic,
			payload: credential.AppChangeEmail{ActorType: audit.ActorAPIKey, ActorID: uuid.NewString(), Reason: "suspicious withdrawals", At: at},
			subject: "Signing is paused for " + app, to: ownersAndAdmins, from: "security@", link: `href="https://platform.ultrafinance.xyz"`,
			text: []string{"An API key of this app", "suspicious withdrawals"},
		},
		{
			topic:   credential.SigningResumedEmailTopic,
			payload: credential.AppChangeEmail{ActorType: staff.Type, ActorID: staff.ID, PausedAt: &pausedAt, At: at},
			subject: "Signing has resumed for " + app, to: ownersAndAdmins, from: "security@", link: `href="https://platform.ultrafinance.xyz"`,
			text: []string{"UltraFinance", "1h30m0s"},
		},
		{
			topic:   credential.SuspendedEmailTopic,
			payload: credential.AppChangeEmail{ActorType: staff.Type, ActorID: staff.ID, Reason: "unpaid fees", At: at},
			subject: app + " has been suspended", to: ownersAndAdmins, from: "security@", link: `href="https://platform.ultrafinance.xyz"`,
			text: []string{"unpaid fees"},
		},
		{
			topic:   credential.CapabilityEmailTopic,
			payload: credential.CapabilityEmail{Capability: "perps", Status: statusActive, MaxLeverage: &leverage, Jurisdictions: []string{"NG", "KE"}, At: at},
			subject: "Perps is available again for " + app, to: ownersAndAdmins, from: "notifications@", link: "/products",
			text: []string{"20x", "NG, KE"},
		},
		{
			topic:   credential.CapabilityEmailTopic,
			payload: credential.CapabilityEmail{Capability: capabilityCopyTrading, Status: statusActive, At: at},
			subject: "Copy trading is available again for " + app, to: ownersAndAdmins, from: "notifications@", link: "/copy-trading",
			text: []string{"Open Copy Trading"},
		},
		{
			topic:   credential.CapabilityEmailTopic,
			payload: credential.CapabilityEmail{Capability: "predictions", Status: "restricted", Reason: "licence missing", At: at},
			subject: "Predictions is restricted for " + app, to: ownersAndAdmins, from: "notifications@", link: "/products",
			text: []string{"licence missing"},
		},
		{
			topic:   credential.StaffAccessEmailTopic,
			payload: credential.StaffAccessEmail{StaffRole: "support", Scope: grantWrite, Reason: "stuck payout", TicketRef: "T-42", ExpiresAt: at.Add(2 * time.Hour)},
			subject: "UltraFinance staff opened access to " + app, to: owners, from: "security@", link: "/audit",
			text: []string{"support staff", "Read and write", "stuck payout", "T-42", "9 Dec 2026, 12:30 UTC"},
		},
	}
	waiting := payoutApprovalEvent{Amount: "5000", Unit: "USDC", Destination: "Main bank", RequestedBy: admin.ID, AdminsMayApprove: true, At: at}
	waiting.Payout.Source, waiting.Payout.ApprovalsRequired = "treasury", 2
	ownersOnly := waiting
	ownersOnly.RequestedBy, ownersOnly.AdminsMayApprove = viewer.ID, false
	approved, rejected := waiting, waiting
	approved.Decision, approved.DecidedBy = "approved", &f.owner.ID
	rejected.Decision, rejected.DecidedBy, rejected.Reason = decisionRejected, &f.owner.ID, "wrong destination"
	tests = append(tests, []struct {
		topic   string
		payload any
		subject string
		to      []string
		from    string
		link    string
		text    []string
	}{
		{
			topic: TopicPayoutApprovalRequested, payload: waiting,
			subject: "A payout from " + app + " is waiting for approval", to: owners, from: "security@", link: "/treasury",
			text: []string{"5000 USDC", "Main bank", "Treasury", admin.Email, "Approvals needed", "9 Dec 2026, 10:30 UTC"},
		},
		{
			topic: TopicPayoutApprovalRequested, payload: ownersOnly,
			subject: "A payout from " + app + " is waiting for approval", to: owners, from: "security@", link: "/treasury",
			text: []string{viewer.Email},
		},
		{
			topic: TopicPayoutApprovalDecided, payload: approved,
			subject: "Your payout from " + app + " was approved", to: []string{admin.Email}, from: "security@", link: "/treasury",
			text: []string{"5000 USDC", "Main bank", f.owner.Email},
		},
		{
			topic: TopicPayoutApprovalDecided, payload: rejected,
			subject: "Your payout from " + app + " was rejected", to: []string{admin.Email}, from: "security@", link: "/treasury",
			text: []string{"wrong destination", f.owner.Email},
		},
	}...)
	sender := email.NewMemorySender()
	mailer, err := email.NewMailer(sender, email.Config{AppURL: "https://platform.ultrafinance.xyz"})
	require.NoError(t, err)
	d := New(f.db.DB, f.sealer, mailer, zap.NewNop(), Config{})
	for i, tt := range tests {
		t.Run(tt.subject, func(t *testing.T) {
			require.Contains(t, Topics(), tt.topic)
			before := len(sender.Messages())
			dedupe := "event-" + strconv.Itoa(i)
			f.enqueue(t, tt.topic, dedupe, tt.payload)
			_, err := d.RunOnce(ctx)
			require.NoError(t, err)
			require.NotNil(t, f.row(t, tt.topic, dedupe).DoneAt)
			sent := sender.Messages()[before:]
			var to []string
			for _, msg := range sent {
				to = append(to, msg.To)
				require.Equal(t, tt.subject, msg.Subject)
				require.Contains(t, msg.From, tt.from)
				require.Contains(t, msg.HTML, tt.link)
				for _, want := range tt.text {
					require.Contains(t, msg.Text, want)
				}
			}
			require.ElementsMatch(t, tt.to, to)

			_, err = f.db.ExecContext(ctx, "update outbox set done_at = null, available_at = now() - interval '1 second' where topic = ? and dedupe_key = ?", tt.topic, dedupe)
			require.NoError(t, err)
			_, err = d.RunOnce(ctx)
			require.NoError(t, err)
			require.NotNil(t, f.row(t, tt.topic, dedupe).DoneAt)
			require.Len(t, sender.Messages(), before+len(tt.to))
		})
	}
}

// TestTopicsIncludeConsoleSends checks the dispatcher claims test pings, test events and resends.
func TestTopicsIncludeConsoleSends(t *testing.T) {
	require.Contains(t, Topics(), credential.TopicTestPing)
	require.Contains(t, Topics(), credential.TopicTestEvent)
	require.Contains(t, Topics(), credential.TopicDeliveryResend)
}
