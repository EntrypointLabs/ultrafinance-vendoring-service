// Package application holds the rules for an organization's apps. Creating inserts a draft app by slug, or returns the
// existing one when the name matches. Updating, pausing and resuming lock the app row, refuse a closed app, and write
// nothing when nothing would change. Pause and resume also queue a message for other services, and a pause set by platform staff cannot be lifted here.
package application

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the statuses a new app starts in, the organization statuses that matter when one is created and the business check outcome that lets an app start live.
const (
	appStatusDraft  = "draft"
	appStatusLive   = "live"
	statusClosed    = "closed"
	statusSuspended = "suspended"
	kybApproved     = "approved"
)

// slugPattern is the shape an app slug must have, the same as the database rule.
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)

// service holds the rules for apps and what each app offers.
type service struct {
	db   *bun.DB
	repo repository
}

// createApp adds an app to an organization, live when the organization is active with an approved business check and a draft otherwise, or returns the same app again when the request is a repeat.
func (s *service) createApp(ctx context.Context, org model.Organization, by caller, req createAppRequest) (model.App, bool, error) {
	if org.Status == statusSuspended || org.Status == statusClosed {
		return model.App{}, false, httperror.Conflict("this organization is " + org.Status + " and cannot create apps")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return model.App{}, false, httperror.BadRequest("name must not be blank")
	}
	if !slugPattern.MatchString(req.Slug) {
		return model.App{}, false, httperror.BadRequest("slug must be 3 to 40 lowercase letters, digits or dashes and must not start or end with a dash")
	}
	now := store.Now()
	row := model.App{
		OrganizationID: org.ID,
		PublicID:       store.NewID(),
		Name:           name,
		Slug:           req.Slug,
		Status:         appStatusDraft,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if org.Status == statusActive && org.KYBStatus == kybApproved {
		row.Status, row.LiveAt = appStatusLive, &now
	}
	var app model.App
	var created bool
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		added, err := s.repo.insertApp(ctx, tx, &row)
		if err != nil {
			return err
		}
		app, err = s.repo.appBySlug(ctx, tx, org.ID, req.Slug)
		if err != nil {
			return err
		}
		if !added {
			if app.Name != name {
				return httperror.Conflict("another app in this organization already uses this slug")
			}
			return nil
		}
		created = true
		after := newAppResponse(app)
		id := app.PublicID.String()
		if err := audit.Record(ctx, tx, audit.Org(org.ID, by.actor, actionAppCreated, targetApp, id).With(nil, after)); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.App(app.AppID, by.actor, actionAppCreated, targetApp, id).With(nil, after))
	})
	return app, created, err
}

// listApps returns one page of an organization's apps.
func (s *service) listApps(ctx context.Context, org model.Organization, page store.Page) ([]model.App, error) {
	return s.repo.apps(ctx, s.db, org.ID, page)
}

// updateApp changes an app's name.
func (s *service) updateApp(ctx context.Context, app model.App, by caller, req updateAppRequest) (model.App, error) {
	var out model.App
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		cur, err := s.repo.lockApp(ctx, tx, app.OrganizationID, app.AppID)
		if err != nil {
			return err
		}
		if err := httpapi.RequireOpen(cur); err != nil {
			return err
		}
		next := cur
		next.Name = strings.TrimSpace(req.Name)
		if next.Name == "" {
			return httperror.BadRequest("name must not be blank")
		}
		out = cur
		if next.Name == cur.Name {
			return nil
		}
		next.UpdatedAt = store.Now()
		if err := s.repo.updateAppSettings(ctx, tx, next); err != nil {
			return err
		}
		out = next
		return audit.Record(ctx, tx, audit.App(cur.AppID, by.actor, actionAppUpdated, targetApp, cur.PublicID.String()).
			With(newAppResponse(cur), newAppResponse(next)))
	})
	return out, err
}

// allowProduct makes sure the app has a capability row for the product and refuses switching on one that platform staff restricted.
func (s *service) allowProduct(ctx context.Context, tx bun.IDB, appID int, by caller, name string, enabled bool) error {
	now := store.Now()
	first := model.AppCapability{
		AppID:            appID,
		Capability:       name,
		PlatformStatus:   statusActive,
		RequestedBy:      by.userID,
		RequestedByActor: by.actorText(),
		RequestedAt:      now,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := s.repo.ensureCapability(ctx, tx, &first); err != nil {
		return err
	}
	row, err := s.repo.capability(ctx, tx, appID, name, true)
	if err != nil {
		return err
	}
	if !enabled || row.PlatformStatus == statusActive {
		return nil
	}
	why := "UltraFinance has restricted " + name + " for this app"
	if row.Reason != nil {
		why += ": " + *row.Reason
	}
	return httperror.Unprocessable(why)
}

// pauseSigning switches the app's kill switch on; pausing an app that is already paused changes nothing.
func (s *service) pauseSigning(ctx context.Context, app model.App, by caller, reason string) (model.App, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return model.App{}, httperror.BadRequest("reason must not be blank")
	}
	var out model.App
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		cur, err := s.repo.lockApp(ctx, tx, app.OrganizationID, app.AppID)
		if err != nil {
			return err
		}
		if err := httpapi.RequireOpen(cur); err != nil {
			return err
		}
		out = cur
		if cur.SigningPausedAt != nil {
			return nil
		}
		now := store.Now()
		actorType := by.actor.Type
		actorID, err := uuid.Parse(by.actor.ID)
		if err != nil {
			return fmt.Errorf("application: pause actor id: %w", err)
		}
		next := cur
		next.SigningPausedAt = &now
		next.SigningPausedActorType = &actorType
		next.SigningPausedActorID = &actorID
		next.SigningPausedReason = &reason
		next.UpdatedAt = now
		if err := s.repo.pauseSigning(ctx, tx, next); err != nil {
			return err
		}
		out = next
		event := audit.App(cur.AppID, by.actor, actionSigningPaused, targetApp, cur.PublicID.String()).
			With(newAppResponse(cur), newAppResponse(next)).Because(reason)
		if err := audit.Record(ctx, tx, event); err != nil {
			return err
		}
		key := credential.SigningDedupeKey(cur.PublicID, now)
		err = outbox.Enqueue(ctx, tx, cur.AppID, credential.EventAppSigningPaused, key, credential.SigningEvent{
			AppID: cur.PublicID, PausedAt: &now, ActorType: by.actor.Type, ActorID: by.actor.ID, Reason: reason,
		})
		if err != nil {
			return err
		}
		return outbox.Enqueue(ctx, tx, cur.AppID, credential.SigningPausedEmailTopic, key, credential.AppChangeEmail{
			ActorType: by.actor.Type, ActorID: by.actor.ID, Reason: reason, At: now,
		})
	})
	return out, err
}

// businessPausers are the actors whose signing pause the business may lift itself: its console users and its API keys.
var businessPausers = []string{audit.ActorConsoleUser, audit.ActorAPIKey}

// resumeSigning switches the kill switch off; a pause set by platform staff or the system cannot be lifted here.
func (s *service) resumeSigning(ctx context.Context, app model.App, by caller) (model.App, error) {
	var out model.App
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		cur, err := s.repo.lockApp(ctx, tx, app.OrganizationID, app.AppID)
		if err != nil {
			return err
		}
		if err := httpapi.RequireOpen(cur); err != nil {
			return err
		}
		out = cur
		if cur.SigningPausedAt == nil {
			return nil
		}
		if cur.SigningPausedActorType == nil || !slices.Contains(businessPausers, *cur.SigningPausedActorType) {
			return httperror.Forbidden("signing was paused by UltraFinance and only UltraFinance can resume it; contact support")
		}
		next := cur
		next.SigningPausedAt = nil
		next.SigningPausedActorType = nil
		next.SigningPausedActorID = nil
		next.SigningPausedReason = nil
		next.UpdatedAt = store.Now()
		if err := s.repo.resumeSigning(ctx, tx, next); err != nil {
			return err
		}
		out = next
		event := audit.App(cur.AppID, by.actor, actionSigningResumed, targetApp, cur.PublicID.String()).
			With(newAppResponse(cur), newAppResponse(next))
		if err := audit.Record(ctx, tx, event); err != nil {
			return err
		}
		key := credential.SigningDedupeKey(cur.PublicID, *cur.SigningPausedAt)
		err = outbox.Enqueue(ctx, tx, cur.AppID, credential.EventAppSigningResumed, key, credential.SigningEvent{
			AppID: cur.PublicID, ActorType: by.actor.Type, ActorID: by.actor.ID,
		})
		if err != nil {
			return err
		}
		return outbox.Enqueue(ctx, tx, cur.AppID, credential.SigningResumedEmailTopic, key, credential.AppChangeEmail{
			ActorType: by.actor.Type, ActorID: by.actor.ID, PausedAt: cur.SigningPausedAt, At: next.UpdatedAt,
		})
	})
	return out, err
}

// checkLeverage refuses a leverage the database could not store.
func checkLeverage(v *decimal.Decimal) error {
	if v == nil {
		return nil
	}
	if !v.IsPositive() || v.GreaterThanOrEqual(decimal.New(1, 4)) || !v.Equal(v.Round(1)) {
		return httperror.BadRequest("max_leverage must be above 0, below 10000 and have at most one decimal place")
	}
	return nil
}

// checkAmount refuses a daily dollar limit the database could not store.
func checkAmount(field string, v *decimal.Decimal) error {
	if v == nil {
		return nil
	}
	if v.IsNegative() || v.GreaterThanOrEqual(decimal.New(1, 18)) || !v.Equal(v.Round(2)) {
		return httperror.BadRequest(field + " must be 0 or more and have at most two decimal places")
	}
	return nil
}
