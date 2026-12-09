// Sends one webhook event to every subscribed endpoint that has not yet answered 2xx for it. Each attempt is
// signed with the endpoint's secret (and its previous one during a rotation), recorded as a webhook_delivery
// row and reflected in the endpoint's success and failure counters. Requests only reach public addresses.

package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/pqtls"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the headers every webhook request carries.
const (
	HeaderEventID   = "UltraFinance-Event-Id"
	HeaderEventType = "UltraFinance-Event-Type"
	HeaderSignature = "UltraFinance-Signature"
)

// These are the endpoint status that receives events and the user agent every request sends.
const (
	endpointActive = "active"
	userAgent      = "UltraFinance-Webhooks/1.0"
)

var errPrivateAddress = errors.New("webhook: endpoint resolves to a non-public address")

// envelope is the JSON body of every webhook request; test is set only on test sends.
type envelope struct {
	ID        uuid.UUID       `json:"id"`
	Type      string          `json:"type"`
	CreatedAt time.Time       `json:"created_at"`
	Data      json.RawMessage `json:"data"`
	Test      bool            `json:"test,omitempty"`
}

// sender posts webhook requests through a client that only dials public addresses.
type sender struct {
	client *http.Client
}

// newSender returns a sender whose requests time out after timeout and never follow redirects.
func newSender(timeout time.Duration) *sender {
	dialer := &net.Dialer{Timeout: timeout, Control: refusePrivate}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig:     pqtls.Config(""),
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
	}
	return &sender{client: &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// refusePrivate stops a connection to any address that is not on the public internet.
func refusePrivate(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !credential.PublicAddress(addr) {
		return errPrivateAddress
	}
	return nil
}

// deliver sends the row's event to every subscribed endpoint that still needs it and reports whether any failed.
func (d *Dispatcher) deliver(ctx context.Context, row model.Outbox, lease *time.Time) error {
	var endpoints []model.WebhookEndpoint
	err := d.db.NewSelect().Model(&endpoints).
		Where("app_id = ?", row.AppID).
		Where("status = ?", endpointActive).
		Where("? = any(events) or ? = any(events)", row.Topic, credential.EventAll).
		Scan(ctx)
	if err != nil {
		return fmt.Errorf("webhook: listing endpoints: %w", err)
	}
	body, err := encode(row, false)
	if err != nil {
		return err
	}
	var errs []error
	for _, endpoint := range endpoints {
		err := d.deliverTo(ctx, row, endpoint, body, lease)
		if errors.Is(err, errLeaseLost) || ctx.Err() != nil {
			return errors.Join(append(errs, err)...)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("endpoint %s: %w", endpoint.ID, err))
		}
	}
	return errors.Join(errs...)
}

// encode builds the JSON body sent for an event row, marked as a test when test is set.
func encode(event model.Outbox, test bool) ([]byte, error) {
	body, err := json.Marshal(envelope{ID: event.ID, Type: event.Topic, CreatedAt: event.CreatedAt.UTC(), Data: event.Payload, Test: test})
	if err != nil {
		return nil, fmt.Errorf("webhook: encoding event: %w", err)
	}
	return body, nil
}

// deliverTo sends the event to one endpoint unless it already took it, and records the attempt.
func (d *Dispatcher) deliverTo(ctx context.Context, row model.Outbox, endpoint model.WebhookEndpoint, body []byte, lease *time.Time) error {
	done, attempt, err := d.history(ctx, row, endpoint)
	if err != nil || done {
		return err
	}
	sendErr, err := d.attempt(ctx, row, row, endpoint, body, attempt, lease)
	if err != nil {
		return err
	}
	return sendErr
}

// attempt renews the lease on the held row, sends the event to one endpoint as the given attempt and records it; it returns the endpoint's failure apart from any other error.
func (d *Dispatcher) attempt(ctx context.Context, held, event model.Outbox, endpoint model.WebhookEndpoint, body []byte, attempt int, lease *time.Time) (error, error) {
	if err := d.renew(ctx, held, lease); err != nil {
		return nil, err
	}
	secrets, err := d.secrets(endpoint)
	if err != nil {
		return nil, err
	}
	started := d.now()
	code, sendErr := d.sender.post(ctx, endpoint.URL, event, body, sign(secrets, started, body))
	took := int(d.now().Sub(started).Milliseconds())
	delivery := model.WebhookDelivery{
		AppID: event.AppID, WebhookEndpointID: endpoint.ID, EventID: event.ID, EventType: event.Topic,
		Attempt: attempt, DurationMs: &took,
	}
	if code != 0 {
		delivery.ResponseCode = &code
	}
	if sendErr == nil && (code < 200 || code > 299) {
		sendErr = fmt.Errorf("webhook: endpoint answered %d", code)
	}
	if sendErr != nil {
		msg := clip(sendErr.Error())
		delivery.Error = &msg
	}
	settled, cancel := settle(ctx)
	defer cancel()
	if err := d.record(settled, delivery, sendErr == nil); err != nil {
		return nil, err
	}
	return sendErr, nil
}

// history reports whether the endpoint already answered 2xx for the event and which attempt number comes next.
func (d *Dispatcher) history(ctx context.Context, row model.Outbox, endpoint model.WebhookEndpoint) (bool, int, error) {
	var past []model.WebhookDelivery
	err := d.db.NewSelect().Model(&past).
		Column("attempt", "response_code").
		Where("app_id = ?", row.AppID).
		Where("webhook_endpoint_id = ?", endpoint.ID).
		Where("event_id = ?", row.ID).
		Scan(ctx)
	if err != nil {
		return false, 0, fmt.Errorf("webhook: reading delivery history: %w", err)
	}
	done, next := false, 1
	for _, p := range past {
		if p.ResponseCode != nil && *p.ResponseCode >= 200 && *p.ResponseCode <= 299 {
			done = true
		}
		next = max(next, p.Attempt+1)
	}
	return done, next, nil
}

// secrets opens the endpoint's current signing secret and, while it is still valid, the previous one.
func (d *Dispatcher) secrets(endpoint model.WebhookEndpoint) ([][]byte, error) {
	current, err := d.sealer.Open(endpoint.SecretEnc, endpoint.KMSKeyRef)
	if err != nil {
		return nil, fmt.Errorf("webhook: opening signing secret: %w", err)
	}
	out := [][]byte{current}
	if endpoint.SecretPrevEnc != nil && endpoint.SecretPrevExpiresAt != nil && d.now().Before(*endpoint.SecretPrevExpiresAt) {
		previous, err := d.sealer.Open(endpoint.SecretPrevEnc, endpoint.KMSKeyRef)
		if err != nil {
			return nil, fmt.Errorf("webhook: opening previous signing secret: %w", err)
		}
		out = append(out, previous)
	}
	return out, nil
}

// record stores the attempt and updates the endpoint's counters in one transaction; a repeated attempt number is ignored.
func (d *Dispatcher) record(ctx context.Context, delivery model.WebhookDelivery, ok bool) error {
	now := d.now().UTC()
	return d.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		_, err := tx.NewInsert().Model(&delivery).
			On("conflict (app_id, webhook_endpoint_id, event_id, attempt) do nothing").
			Exec(ctx)
		if err != nil {
			return fmt.Errorf("webhook: recording delivery: %w", err)
		}
		q := tx.NewUpdate().Model((*model.WebhookEndpoint)(nil)).
			Where("app_id = ?", delivery.AppID).
			Where("id = ?", delivery.WebhookEndpointID).
			Set("updated_at = ?", now)
		if ok {
			q = q.Set("failure_streak = 0").Set("last_success_at = ?", now)
		} else {
			code := "network_error"
			if delivery.ResponseCode != nil {
				code = strconv.Itoa(*delivery.ResponseCode)
			}
			q = q.Set("failure_streak = failure_streak + 1").Set("last_failure_at = ?", now).Set("last_failure_code = ?", code)
		}
		if _, err := q.Exec(ctx); err != nil {
			return fmt.Errorf("webhook: updating endpoint counters: %w", err)
		}
		if ok {
			return nil
		}
		return d.disableIfFailing(ctx, tx, delivery.AppID, delivery.WebhookEndpointID, now)
	})
}

// post sends one signed request and returns the response status, or zero when no response came back.
func (s *sender) post(ctx context.Context, url string, row model.Outbox, body []byte, signature string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("webhook: building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set(HeaderEventID, row.ID.String())
	req.Header.Set(HeaderEventType, row.Topic)
	req.Header.Set(HeaderSignature, signature)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("webhook: sending: %w", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// sign builds the signature header: the time, then one HMAC-SHA256 of "<time>.<body>" per secret.
func sign(secrets [][]byte, at time.Time, body []byte) string {
	ts := strconv.FormatInt(at.Unix(), 10)
	header := "t=" + ts
	for _, key := range secrets {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(ts + "."))
		mac.Write(body)
		header += ",v1=" + hex.EncodeToString(mac.Sum(nil))
	}
	return header
}
