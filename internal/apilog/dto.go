// The filter and range names this package accepts, the JSON replies of the Logs and Analytics routes, and the
// helpers that copy database rows into those reply shapes.

package apilog

import (
	"time"

	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the query parameter names the list and analytics routes read.
const (
	statusQuery = "status"
	pathQuery   = "path"
	rangeQuery  = "range"
)

// statusClasses maps each accepted status class to the lowest status in it.
var statusClasses = map[string]int{"2xx": 200, "3xx": 300, "4xx": 400, "5xx": 500}

// ranges maps each accepted analytics range to its number of days.
var ranges = map[string]int{"7d": 7, "30d": 30, "90d": 90}

// defaultRange is the analytics range used when none is given.
const defaultRange = "30d"

// logFilter narrows a list of request logs; zero values mean no filter.
type logFilter struct {
	MinStatus  int
	PathPrefix string
}

// logResponse is one API request as the console shows it.
type logResponse struct {
	ID        uuid.UUID `json:"id"`
	RequestID string    `json:"request_id"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Route     string    `json:"route"`
	Status    int       `json:"status"`
	LatencyMS float64   `json:"latency_ms"`
	APIKeyID  uuid.UUID `json:"api_key_id"`
	KeyID     string    `json:"key_id"`
	ClientIP  *string   `json:"client_ip,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// dayRow is one day of request totals read from the database.
type dayRow struct {
	Day          time.Time `bun:"day"`
	Requests     int64     `bun:"requests"`
	ClientErrors int64     `bun:"client_errors"`
	ServerErrors int64     `bun:"server_errors"`
	P50US        float64   `bun:"p50_us"`
}

// totalsRow is the request totals of a window read from the database.
type totalsRow struct {
	Requests     int64   `bun:"requests"`
	ServerErrors int64   `bun:"server_errors"`
	P50US        float64 `bun:"p50_us"`
}

// Totals are an app's API requests in a window: how many, how many failed on the server, the share that did and the median time taken.
type Totals struct {
	Requests     int64   `json:"requests"`
	ServerErrors int64   `json:"server_errors"`
	ErrorRate    float64 `json:"error_rate"`
	P50LatencyMS float64 `json:"p50_latency_ms"`
}

// dayResponse is one day of the analytics series.
type dayResponse struct {
	Date         string  `json:"date"`
	Requests     int64   `json:"requests"`
	ClientErrors int64   `json:"client_errors"`
	ServerErrors int64   `json:"server_errors"`
	ErrorRate    float64 `json:"error_rate"`
	P50LatencyMS float64 `json:"p50_latency_ms"`
}

// analyticsResponse is the analytics reply: the range asked for and one entry per day, oldest first.
type analyticsResponse struct {
	Range string        `json:"range"`
	From  string        `json:"from"`
	To    string        `json:"to"`
	Days  []dayResponse `json:"days"`
}

// dateLayout is how a day is written in replies.
const dateLayout = time.DateOnly

// toLogResponse copies a request log row into its reply shape.
func toLogResponse(r model.APIRequestLog) logResponse {
	return logResponse{
		ID: r.ID, RequestID: r.RequestID, Method: r.Method, Path: r.Path, Route: r.Route, Status: r.Status,
		LatencyMS: usToMS(float64(r.LatencyUS)), APIKeyID: r.APIKeyID, KeyID: r.KeyID, ClientIP: r.ClientIP,
		CreatedAt: r.CreatedAt,
	}
}

// toDayResponse copies one day of totals into its reply shape, with the share of requests that failed on the server.
func toDayResponse(day time.Time, r dayRow) dayResponse {
	out := dayResponse{
		Date: day.Format(dateLayout), Requests: r.Requests, ClientErrors: r.ClientErrors, ServerErrors: r.ServerErrors,
		P50LatencyMS: usToMS(r.P50US),
	}
	out.ErrorRate = errorRate(r.Requests, r.ServerErrors)
	return out
}

// errorRate is the share of requests that failed on the server, or zero when there were none.
func errorRate(requests, serverErrors int64) float64 {
	if requests == 0 {
		return 0
	}
	return float64(serverErrors) / float64(requests)
}

// usToMS turns microseconds into milliseconds.
func usToMS(us float64) float64 {
	return us / 1000
}
