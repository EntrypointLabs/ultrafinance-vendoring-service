// Package upstream sends one request to another service and maps its reply. Do returns the raw body and headers of a
// 2xx reply; JSON decodes that body into a value. Errors are *httperror.Error values ready for the console, or, for a
// Forwarding client that passes the caller's own credentials on, every 4xx reply as the service gave it.
package upstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
)

// MaxReplyBytes is the largest reply this service reads from another service.
const MaxReplyBytes = 32 << 20

// CodeUpstreamError is the error code sent when another service failed or answered something unexpected.
const CodeUpstreamError = "upstream_error"

// passed lists the upstream statuses whose status, code and message reach the console unchanged.
var passed = map[int]bool{
	http.StatusBadRequest:          true,
	http.StatusNotFound:            true,
	http.StatusConflict:            true,
	http.StatusUnprocessableEntity: true,
	http.StatusLocked:              true,
	http.StatusNotImplemented:      true,
	http.StatusServiceUnavailable:  true,
}

// Client calls one other service with this service's service token, or with the caller's own credentials when forwarding.
type Client struct {
	name    string
	base    string
	http    *http.Client
	forward bool
}

// New returns a client for the named service at baseURL that sends through h; with an empty baseURL every call answers 503.
func New(name, baseURL string, h *http.Client) *Client {
	return &Client{name: name, base: strings.TrimRight(baseURL, "/"), http: h}
}

// Forwarding returns a client for the named service that sends the caller's own credentials, so every 4xx and 5xx reply keeps its status, code and message; with an empty baseURL every call answers 503.
func Forwarding(name, baseURL string, h *http.Client) *Client {
	c := New(name, baseURL, h)
	c.forward = true
	return c
}

// Configured reports whether the client has an address to call.
func (c *Client) Configured() bool {
	return c != nil && c.base != "" && c.http != nil
}

// Request is one call to another service.
type Request struct {
	Method         string
	Path           string
	Query          url.Values
	Body           any
	IdempotencyKey string
	Header         http.Header
}

// Reply is a successful answer: its body and headers.
type Reply struct {
	Status int
	Body   []byte
	Header http.Header
}

// Do sends the request and returns a 2xx reply, or the mapped error.
func (c *Client) Do(ctx context.Context, r Request) (Reply, error) {
	if !c.Configured() {
		name := "upstream"
		if c != nil {
			name = c.name
		}
		return Reply{}, httperror.New(http.StatusServiceUnavailable, name+"_not_configured", "the "+name+" service is not configured")
	}
	req, err := c.build(ctx, r)
	if err != nil {
		return Reply{}, c.failed("build request").Wrap(err)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return Reply{}, c.failed("send request").Wrap(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, MaxReplyBytes+1))
	if err != nil {
		return Reply{}, c.failed("read reply").Wrap(err)
	}
	if len(body) > MaxReplyBytes {
		return Reply{}, c.failed("reply too large")
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return Reply{}, c.mapStatus(res.StatusCode, res.Header, body)
	}
	return Reply{Status: res.StatusCode, Body: body, Header: res.Header}, nil
}

// JSON sends the request and decodes a 2xx reply into out.
func (c *Client) JSON(ctx context.Context, r Request, out any) error {
	reply, err := c.Do(ctx, r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(reply.Body, out); err != nil {
		return c.failed("unreadable reply").Wrap(err)
	}
	return nil
}

// build makes the HTTP request, with the given headers, a JSON body and retry key when given.
func (c *Client) build(ctx context.Context, r Request) (*http.Request, error) {
	target := c.base + r.Path
	if len(r.Query) > 0 {
		target += "?" + r.Query.Encode()
	}
	var body io.Reader
	if r.Body != nil {
		raw, err := json.Marshal(r.Body)
		if err != nil {
			return nil, fmt.Errorf("encode body: %w", err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, target, body)
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	for name, values := range r.Header {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.IdempotencyKey != "" {
		req.Header.Set(middleware.IdempotencyKeyHeader, r.IdempotencyKey)
	}
	return req, nil
}

// mapStatus turns a failed upstream reply into the error the caller gets; a passed reply keeps its message at any status, because the service upstream wrote it for the caller, and keeps its transient mark, so this service stores nothing for a refusal the upstream stored nothing for.
func (c *Client) mapStatus(status int, header http.Header, body []byte) *httperror.Error {
	if !passed[status] && (!c.forward || status < 400) {
		return c.failed(fmt.Sprintf("answered %d", status))
	}
	var parsed httperror.Response
	code, msg := "", http.StatusText(status)
	if json.Unmarshal(body, &parsed) == nil {
		code, msg = parsed.Error.Code, parsed.Error.Message
	}
	if code == "" {
		code = strings.ReplaceAll(strings.ToLower(http.StatusText(status)), " ", "_")
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &httperror.Error{Status: status, Code: code, Message: msg, Public: true, Transient: httperror.IsTransient(header)}
}

// failed is the 502 reply for an upstream failure, naming what went wrong for the log.
func (c *Client) failed(what string) *httperror.Error {
	return httperror.New(http.StatusBadGateway, CodeUpstreamError, c.name+" service: "+what)
}

// ForwardKey derives the retry key sent upstream from the caller, the app and the console's own key, so two callers' keys never meet upstream.
func ForwardKey(caller, app, key string) string {
	sum := sha256.Sum256([]byte(caller + "\n" + app + "\n" + key))
	return hex.EncodeToString(sum[:])
}
