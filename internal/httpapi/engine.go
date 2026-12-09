// Package httpapi builds the gin web server with the steps every request passes through: request id, crash recovery,
// request logging, compression of large replies and browser origin rules. Also defines the two per-request limits:
// Timeout puts a deadline on the request and answers with a JSON 504 if nothing was sent by then, and
// BodyLimit caps how many bytes of the request body may be read, and LargeBody widens that cap for one route that takes a file.
package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-playground/validator/v10"
	"go.uber.org/zap"
)

// These are the probe URLs: health and ready check the database, live only answers that the process runs.
const (
	HealthPath = "/healthz"
	ReadyPath  = "/readyz"
	LivePath   = "/livez"
)

// rawBodyKey names where BodyLimit keeps the request body before it is capped.
const rawBodyKey = "httpapi.raw_body"

// DocsTitle is the heading shown on the API reference page.
const DocsTitle = "UltraFinance Vendoring Service API"

// EngineConfig holds the trusted proxy list, compression size and browser origins for the web server.
type EngineConfig struct {
	TrustedProxies []string
	GzipThreshold  int
	CORS           middleware.CORSConfig
}

// NewEngine creates the web server with request IDs, crash recovery, request logging, compression and CORS.
func NewEngine(log *zap.Logger, cfg EngineConfig) (*gin.Engine, error) {
	if v, ok := binding.Validator.Engine().(*validator.Validate); ok {
		v.RegisterTagNameFunc(jsonName)
	}
	e := gin.New()
	e.RedirectTrailingSlash = false
	e.HandleMethodNotAllowed = true
	if err := e.SetTrustedProxies(cfg.TrustedProxies); err != nil {
		return nil, fmt.Errorf("httpapi: trusted proxies: %w", err)
	}
	e.Use(
		middleware.RequestID(),
		middleware.Recovery(log),
		middleware.RequestLoggerWithHealthPaths(log, HealthPath, ReadyPath, LivePath),
		middleware.Gzip(cfg.GzipThreshold),
		middleware.CORS(cfg.CORS),
	)
	return e, nil
}

// jsonName returns the JSON name of a struct field so binding errors name fields the way clients send them.
func jsonName(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "" || name == "-" {
		return f.Name
	}
	return name
}

// Timeout stops a request after the given time and replies with a timeout error if nothing was sent yet.
func Timeout(d time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), d)
		defer cancel()
		c.Request = c.Request.WithContext(ctx)
		c.Next()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && !c.Writer.Written() {
			httperror.Write(c, httperror.New(http.StatusGatewayTimeout, "timeout", "request timed out"))
		}
	}
}

// BodyLimit rejects request bodies larger than the given number of bytes, and keeps the body as it arrived so LargeBody can widen the limit for one route.
func BodyLimit(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(rawBodyKey, c.Request.Body)
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
		c.Next()
	}
}

// LargeBody replaces the group's body limit with a larger one on a single route that takes a file.
func LargeBody(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if raw, ok := c.Get(rawBodyKey); ok {
			if body, ok := raw.(io.ReadCloser); ok {
				c.Request.Body = http.MaxBytesReader(c.Writer, body, maxBytes)
			}
		}
		c.Next()
	}
}
