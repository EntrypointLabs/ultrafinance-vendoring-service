// Tests the upstream client against a fake service: a missing address answers 503 with a clear code, a good reply is
// decoded with the query, body, headers and retry key sent, upstream errors are mapped so the console never sees the
// upstream's 401, 403 or 429 while a forwarding client passes every 4xx and 5xx on, and forwarded keys differ per caller.

package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/stretchr/testify/require"
)

// statusOf returns the HTTP error a call failed with.
func statusOf(t *testing.T, err error) *httperror.Error {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "error %v is not an HTTP error", err)
	return he
}

// TestNotConfigured checks a client without an address, or no client at all, answers 503 naming the service.
func TestNotConfigured(t *testing.T) {
	ctx := context.Background()
	c := New("wallet", "", nil)
	require.False(t, c.Configured())
	_, err := c.Do(ctx, Request{Method: http.MethodGet, Path: "/x"})
	he := statusOf(t, err)
	require.Equal(t, http.StatusServiceUnavailable, he.Status)
	require.Equal(t, "wallet_not_configured", he.Code)

	var none *Client
	_, err = none.Do(ctx, Request{Method: http.MethodGet, Path: "/x"})
	require.Equal(t, http.StatusServiceUnavailable, statusOf(t, err).Status)
}

// TestJSONSendsAndDecodes checks the path, query, body, headers and retry key reach the service and the reply is decoded.
func TestJSONSendsAndDecodes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/internal/v1/apps/7/thing", r.URL.Path)
		require.Equal(t, "5", r.URL.Query().Get("limit"))
		require.Equal(t, "k1", r.Header.Get(middleware.IdempotencyKeyHeader))
		require.Equal(t, "application/json", r.Header.Get("Content-Type"))
		require.Equal(t, "Bearer uf_sk_live_a.b", r.Header.Get("Authorization"))
		require.Equal(t, "application/json", r.Header.Get("Accept"))
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.JSONEq(t, `{"reference":"r"}`, string(body))
		w.Header().Set("X-Next-Cursor", "c2")
		_, _ = w.Write([]byte(`{"id":"a"}`))
	}))
	t.Cleanup(srv.Close)
	c := New("wallet", srv.URL+"/", srv.Client())
	var out struct {
		ID string `json:"id"`
	}
	req := Request{Method: http.MethodPost, Path: "/internal/v1/apps/7/thing", Query: url.Values{"limit": {"5"}}, Body: map[string]string{"reference": "r"}, IdempotencyKey: "k1",
		Header: http.Header{"Authorization": {"Bearer uf_sk_live_a.b"}, "Accept": {"text/html"}}}
	require.NoError(t, c.JSON(context.Background(), req, &out))
	require.Equal(t, "a", out.ID)
	reply, err := c.Do(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, "c2", reply.Header.Get("X-Next-Cursor"))
}

// TestErrorMapping checks which upstream statuses pass through and which become 502.
func TestErrorMapping(t *testing.T) {
	status := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(httperror.Response{Error: httperror.Body{Code: "some_code", Message: "some message"}})
	}))
	t.Cleanup(srv.Close)
	c := New("routing", srv.URL, srv.Client())
	for in, want := range map[int]int{
		http.StatusBadRequest:          http.StatusBadRequest,
		http.StatusNotFound:            http.StatusNotFound,
		http.StatusConflict:            http.StatusConflict,
		http.StatusUnprocessableEntity: http.StatusUnprocessableEntity,
		http.StatusLocked:              http.StatusLocked,
		http.StatusNotImplemented:      http.StatusNotImplemented,
		http.StatusServiceUnavailable:  http.StatusServiceUnavailable,
		http.StatusUnauthorized:        http.StatusBadGateway,
		http.StatusForbidden:           http.StatusBadGateway,
		http.StatusTooManyRequests:     http.StatusBadGateway,
		http.StatusInternalServerError: http.StatusBadGateway,
	} {
		status = in
		_, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/v1/world/markets"})
		he := statusOf(t, err)
		require.Equal(t, want, he.Status, "upstream %d", in)
		if want == http.StatusBadGateway {
			require.Equal(t, CodeUpstreamError, he.Code)
		} else {
			require.Equal(t, "some_code", he.Code)
			require.Equal(t, "some message", he.Message)
			require.True(t, he.Public, "a passed reply keeps its message, upstream %d", in)
		}
	}

	srv.Close()
	_, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/v1/world/markets"})
	require.Equal(t, http.StatusBadGateway, statusOf(t, err).Status, "a service that cannot be reached is a 502")
}

// TestForwardingPassesCallerErrors checks a forwarding client keeps every 4xx and 5xx status with its code, including 401, 403, 429, 500 and 504.
func TestForwardingPassesCallerErrors(t *testing.T) {
	status := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(httperror.Response{Error: httperror.Body{Code: "test_key_read_only", Message: "test keys cannot trade"}})
	}))
	t.Cleanup(srv.Close)
	c := Forwarding("routing", srv.URL, srv.Client())
	for in, want := range map[int]int{
		http.StatusUnauthorized:        http.StatusUnauthorized,
		http.StatusForbidden:           http.StatusForbidden,
		http.StatusTooManyRequests:     http.StatusTooManyRequests,
		http.StatusNotFound:            http.StatusNotFound,
		http.StatusServiceUnavailable:  http.StatusServiceUnavailable,
		http.StatusInternalServerError: http.StatusInternalServerError,
		http.StatusBadGateway:          http.StatusBadGateway,
		http.StatusGatewayTimeout:      http.StatusGatewayTimeout,
	} {
		status = in
		_, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/v1/venues"})
		he := statusOf(t, err)
		require.Equal(t, want, he.Status, "upstream %d", in)
		require.Equal(t, "test_key_read_only", he.Code, "upstream %d", in)
	}

	status = http.StatusAccepted
	reply, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/v1/venues"})
	require.NoError(t, err)
	require.Equal(t, http.StatusAccepted, reply.Status, "a 2xx reply keeps its status")
}

// TestTransientMarkPassesOn checks an upstream refusal marked transient stays transient here and an unmarked one does not.
func TestTransientMarkPassesOn(t *testing.T) {
	transient := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if transient {
			w.Header().Set(httperror.TransientHeader, "true")
		}
		w.WriteHeader(http.StatusPaymentRequired)
		_ = json.NewEncoder(w).Encode(httperror.Response{Error: httperror.Body{Code: "insufficient_funds", Message: "treasury too small"}})
	}))
	t.Cleanup(srv.Close)
	c := Forwarding("wallet", srv.URL, srv.Client())
	for _, want := range []bool{true, false} {
		transient = want
		_, err := c.Do(context.Background(), Request{Method: http.MethodPost, Path: "/v1/customers/c/allocations"})
		he := statusOf(t, err)
		require.Equal(t, http.StatusPaymentRequired, he.Status)
		require.Equal(t, want, he.Transient)
	}
}

// TestUnreadableReply checks a 200 that is not the expected JSON is a 502.
func TestUnreadableReply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	t.Cleanup(srv.Close)
	var out map[string]any
	err := New("wallet", srv.URL, srv.Client()).JSON(context.Background(), Request{Method: http.MethodGet, Path: "/"}, &out)
	require.Equal(t, http.StatusBadGateway, statusOf(t, err).Status)
}

// TestForwardKey checks the forwarded key is stable and differs for another caller, app or key.
func TestForwardKey(t *testing.T) {
	k := ForwardKey("console:u1", "app1", "key")
	require.Len(t, k, 64)
	require.Equal(t, k, ForwardKey("console:u1", "app1", "key"))
	require.NotEqual(t, k, ForwardKey("console:u2", "app1", "key"))
	require.NotEqual(t, k, ForwardKey("console:u1", "app2", "key"))
	require.NotEqual(t, k, ForwardKey("console:u1", "app1", "other"))
}
