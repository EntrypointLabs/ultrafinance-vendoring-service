// Staff routes for the market catalog sync: one shows each venue's latest outcome, one runs a sync now. Running needs
// an engineer or risk role and a retry key; it may name one venue and, for that venue only, lift the mass delist
// guard. A run another replica is already doing answers 503, which is not kept, so the same key can be sent again.
// Each finished manual run is written to the platform audit trail.

package marketsync

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// codeSyncUnavailable is the error code sent when the sync is off or another replica is running it.
const codeSyncUnavailable = "market_sync_unavailable"

// Register returns the module that adds the sync routes for s to the admin router.
func Register(s *Syncer) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := handler{d: d, s: s}
		r.Admin.GET("/markets/sync", h.status)
		r.Admin.POST("/markets/sync", r.Guards.StaffRole(authn.StaffEngineer, authn.StaffRisk), r.Guards.Idempotency(), h.trigger)
	}
}

// RunRequest is the body for running a sync now: every venue, or only venue; force lifts the mass delist guard for that one venue.
type RunRequest struct {
	Venue string `json:"venue" binding:"omitempty,max=32"`
	Force bool   `json:"force"`
}

// VenueView is one venue's latest sync outcome, counts, backoff and whether it has been failing too long.
type VenueView struct {
	Venue               string     `json:"venue"`
	LastAttemptAt       *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt       *time.Time `json:"last_success_at,omitempty"`
	LastErrorAt         *time.Time `json:"last_error_at,omitempty"`
	LastError           *string    `json:"last_error,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	FailingSince        *time.Time `json:"failing_since,omitempty"`
	NextAttemptAt       *time.Time `json:"next_attempt_at,omitempty"`
	Added               int        `json:"added"`
	Updated             int        `json:"updated"`
	Delisted            int        `json:"delisted"`
	Stale               bool       `json:"stale"`
}

// StatusView is the sync's state: whether it is on and each configured venue.
type StatusView struct {
	Enabled bool        `json:"enabled"`
	Venues  []VenueView `json:"venues"`
}

// RunView is a manual run's outcome per venue and the venues' state after it.
type RunView struct {
	Results []VenueResult `json:"results"`
	Venues  []VenueView   `json:"venues"`
}

// handler turns staff requests into syncer calls.
type handler struct {
	d httpapi.Deps
	s *Syncer
}

// status shows the latest sync outcome of every venue.
// @Summary Show the market catalog sync
// @Description Any staff member. Lists each synced venue's latest attempt, success and error, the counts of its last successful run, failures in a row, the next try after a backoff, and stale when it has failed for longer than MARKET_SYNC_STALE_AFTER.
// @Tags admin-markets
// @Produce json
// @Security StaffAuth
// @Success 200 {object} StatusView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Router /admin/v1/markets/sync [get]
func (h handler) status(c *gin.Context) {
	venues, err := h.views(c.Request.Context())
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, StatusView{Enabled: h.s.Enabled(), Venues: venues})
}

// trigger runs a sync now and records it in the platform audit trail.
// @Summary Run the market catalog sync now
// @Description Engineer, risk or admin. Syncs every venue, or only venue, ignoring any backoff. force lifts the mass delist guard (MARKET_SYNC_MAX_DELIST_PCT) for one run of the named venue and needs venue. A venue that fails is left untouched and reported. Safe to retry: a repeat with the same Idempotency-Key replays the first answer. Answers 503 while another replica is running a sync, or when ROUTING_URL is not set.
// @Tags admin-markets
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param Idempotency-Key header string true "Unique key for this write"
// @Param body body RunRequest true "Venue and force; send {} to sync every venue"
// @Success 200 {object} RunView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the engineer or risk role"
// @Failure 422 {object} httperror.Response "Unknown venue, or force without a venue"
// @Failure 503 {object} httperror.Response "Sync off, or running on another replica"
// @Router /admin/v1/markets/sync [post]
func (h handler) trigger(c *gin.Context) {
	var req RunRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	opts, err := h.options(c, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	ctx := c.Request.Context()
	results, ran, err := h.s.RunOnce(ctx, opts)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	if !ran {
		h.d.Fail(c, httperror.New(http.StatusServiceUnavailable, codeSyncUnavailable, "a market sync is already running; try again shortly"))
		return
	}
	err = store.InTx(ctx, h.s.db, func(ctx context.Context, tx bun.Tx) error {
		return audit.Record(ctx, tx, audit.Platform(opts.Actor, "market_sync.triggered", targetSync, req.Venue).With(req, results))
	})
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	venues, err := h.views(ctx)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, RunView{Results: results, Venues: venues})
}

// options checks a run request and turns it into run options naming the staff caller.
func (h handler) options(c *gin.Context, req RunRequest) (RunOptions, error) {
	if !h.s.Enabled() {
		return RunOptions{}, httperror.New(http.StatusServiceUnavailable, codeSyncUnavailable, "the market sync is off: ROUTING_URL is not set")
	}
	opts := RunOptions{Force: req.Force, Actor: authn.Actor(c)}
	if req.Venue != "" {
		if !slices.Contains(h.s.Venues(), req.Venue) {
			return RunOptions{}, httperror.Unprocessable("venue must be one of " + strings.Join(h.s.Venues(), ", "))
		}
		opts.Venues = []string{req.Venue}
	}
	if req.Force && req.Venue == "" {
		return RunOptions{}, httperror.Unprocessable("force lifts the delist guard for one venue only: name the venue")
	}
	return opts, nil
}

// views returns every configured venue's state in its reply shape.
func (h handler) views(ctx context.Context) ([]VenueView, error) {
	states, err := h.s.States(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]VenueView, 0, len(states))
	for _, st := range states {
		out = append(out, h.view(st))
	}
	return out, nil
}

// view turns a venue state row into its reply shape.
func (h handler) view(st model.MarketSyncState) VenueView {
	return VenueView{
		Venue: st.Venue, LastAttemptAt: st.LastAttemptAt, LastSuccessAt: st.LastSuccessAt, LastErrorAt: st.LastErrorAt,
		LastError: st.LastError, ConsecutiveFailures: st.ConsecutiveFailures, FailingSince: st.FailingSince,
		NextAttemptAt: st.NextAttemptAt, Added: st.Added, Updated: st.Updated, Delisted: st.Delisted, Stale: h.s.Stale(st),
	}
}
