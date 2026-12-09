// Staff rules for apps and their capabilities. Every change locks the app row, does nothing when the app is
// already as wanted, and otherwise writes the audit events (app trail and platform trail) and a queue message
// in the same transaction. It covers going live, suspending, closing, the signing kill switch, the review
// queue with its cursor, and decisions, which restrict a capability and switch its product off, or lift the restriction.

package platform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// capabilities lists every capability an app can have.
var capabilities = []string{"perps", "spot", "predictions", "copy_trading"}

// jurisdictionPattern matches a country code, optionally followed by a region code.
var jurisdictionPattern = regexp.MustCompile(`^[A-Z]{2}(-[A-Z0-9]{1,3})?$`)

// appChange describes one staff change to an app for its audit trail and its message queue; Message and Key replace the default staff message when set, and EmailTopic has the organization's people emailed.
type appChange struct {
	Action     string
	Topic      string
	Reason     string
	Before     any
	After      any
	Message    any
	Key        string
	EmailTopic string
}

// appMessage is the queued message that announces a staff change to an app.
type appMessage struct {
	AppID      uuid.UUID `json:"app_id"`
	Action     string    `json:"action"`
	Reason     string    `json:"reason,omitempty"`
	Before     any       `json:"before,omitempty"`
	After      any       `json:"after,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}

// appStatusEvent is the payload of the app.status_changed webhook event, sent when an app goes live, is suspended, is restored or is closed.
type appStatusEvent struct {
	AppID          uuid.UUID `json:"app_id"`
	Status         string    `json:"status"`
	PreviousStatus string    `json:"previous_status"`
	Reason         string    `json:"reason,omitempty"`
	ChangedAt      time.Time `json:"changed_at"`
}

// SampleEvents returns a realistic payload for each webhook this package sends, built the way the real ones are, for console test sends.
func SampleEvents(appID uuid.UUID) map[string]any {
	return map[string]any{
		topicStatusChanged: appStatusEvent{AppID: appID, Status: statusSuspended, PreviousStatus: statusLive, Reason: "Paused while we review unusual activity", ChangedAt: time.Now().UTC()},
	}
}

// applyAppChange makes one change to a locked app and describes it, or returns nothing when the app is already as wanted.
type applyAppChange func(ctx context.Context, tx bun.Tx, app model.App, now time.Time) (*appChange, error)

// queueToken is the decoded form of the review queue cursor, naming the last row by its app's public id.
type queueToken struct {
	RequestedAt time.Time `json:"t"`
	AppID       uuid.UUID `json:"a"`
	Capability  string    `json:"c"`
}

// listApps returns apps after the one named by the page cursor, with one extra row to show whether more follow.
func (s *service) listApps(ctx context.Context, status string, orgPublicID uuid.UUID, page store.Page) ([]model.App, error) {
	f := appFilter{Status: status}
	if orgPublicID != uuid.Nil {
		org, err := s.repo.orgByPublicID(ctx, s.db, orgPublicID, false)
		if err != nil {
			return nil, err
		}
		f.OrganizationID = &org.ID
	}
	after, err := afterID(page, func(publicID uuid.UUID) (int, error) {
		app, err := s.repo.appByPublicID(ctx, s.db, publicID)
		return app.AppID, err
	})
	if err != nil {
		return nil, err
	}
	return s.repo.listApps(ctx, s.db, f, after, page.Limit+1)
}

// orgPublicIDs returns the public id of each organization that owns one of the given apps.
func (s *service) orgPublicIDs(ctx context.Context, apps []model.App) (map[int]uuid.UUID, error) {
	ids := make([]int, 0, len(apps))
	for _, app := range apps {
		if !slices.Contains(ids, app.OrganizationID) {
			ids = append(ids, app.OrganizationID)
		}
	}
	orgs, err := s.repo.orgsByIDs(ctx, s.db, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[int]uuid.UUID, len(orgs))
	for _, org := range orgs {
		out[org.ID] = org.PublicID
	}
	return out, nil
}

// appPublicIDs returns the public id of each app with one of the given internal ids.
func (s *service) appPublicIDs(ctx context.Context, appIDs []int) (map[int]uuid.UUID, error) {
	slices.Sort(appIDs)
	apps, err := s.repo.appsByIDs(ctx, s.db, slices.Compact(appIDs))
	if err != nil {
		return nil, err
	}
	out := make(map[int]uuid.UUID, len(apps))
	for _, app := range apps {
		out[app.AppID] = app.PublicID
	}
	return out, nil
}

// showApp returns one app in its reply shape.
func (s *service) showApp(ctx context.Context, app model.App) (AppView, error) {
	org, err := s.repo.orgByID(ctx, s.db, app.OrganizationID)
	if err != nil {
		return AppView{}, err
	}
	return appView(app, org.PublicID), nil
}

// changeApp runs changeAppIn in a transaction of its own.
func (s *service) changeApp(ctx context.Context, by caller, appID int, apply applyAppChange) (model.App, error) {
	var out model.App
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		out, err = s.changeAppIn(ctx, tx, by, appID, apply)
		return err
	})
	return out, err
}

// changeAppIn locks an app, applies one change unless it is already in place, and writes its audit events and queue message in the caller's transaction.
func (s *service) changeAppIn(ctx context.Context, tx bun.Tx, by caller, appID int, apply applyAppChange) (model.App, error) {
	app, err := s.repo.appByID(ctx, tx, appID, true)
	if err != nil {
		return app, err
	}
	now := store.Now()
	change, err := apply(ctx, tx, app, now)
	if err != nil || change == nil {
		return app, err
	}
	out, err := s.repo.appByID(ctx, tx, appID, false)
	if err != nil {
		return out, err
	}
	event := audit.App(app.AppID, by.Actor, change.Action, targetApp, app.PublicID.String()).
		With(change.Before, change.After).
		Because(change.Reason)
	if err := record(ctx, tx, withPlatform(event)...); err != nil {
		return out, err
	}
	message, key := change.Message, change.Key
	if message == nil {
		message = appMessage{AppID: app.PublicID, Action: change.Action, Reason: change.Reason, Before: change.Before, After: change.After, OccurredAt: now}
		key = fmt.Sprintf("%s:%s:%d", app.PublicID, change.Action, now.UnixMicro())
	}
	if change.Topic == topicStatusChanged {
		message = appStatusEvent{AppID: app.PublicID, Status: out.Status, PreviousStatus: app.Status, Reason: change.Reason, ChangedAt: now}
	}
	if err := outbox.Enqueue(ctx, tx, app.AppID, change.Topic, key, message); err != nil || change.EmailTopic == "" {
		return out, err
	}
	return out, outbox.Enqueue(ctx, tx, app.AppID, change.EmailTopic, key, credential.AppChangeEmail{
		ActorType: by.Actor.Type, ActorID: by.Actor.ID, Reason: change.Reason, PausedAt: app.SigningPausedAt, At: now,
	})
}

// moveApp moves an app to a new status when it is in one of the allowed statuses; an app already there is left alone.
func (s *service) moveApp(ctx context.Context, by caller, appID int, to, action, reason string, from ...string) (model.App, error) {
	return s.changeApp(ctx, by, appID, func(ctx context.Context, tx bun.Tx, app model.App, now time.Time) (*appChange, error) {
		if app.Status == to {
			return nil, nil
		}
		if !slices.Contains(from, app.Status) {
			return nil, httperror.Conflict("an app cannot move from " + app.Status + " to " + to)
		}
		if err := s.repo.setAppStatus(ctx, tx, app.AppID, app.Status, to, now); err != nil {
			return nil, err
		}
		return statusChange(action, reason, app.Status, to), nil
	})
}

// statusChange describes a move of an app from one status to another, which is sent to the business as app.status_changed; a suspension is also emailed.
func statusChange(action, reason, from, to string) *appChange {
	change := &appChange{
		Action: action,
		Topic:  topicStatusChanged,
		Reason: reason,
		Before: map[string]string{"status": from},
		After:  map[string]string{"status": to},
	}
	if to == statusSuspended {
		change.EmailTopic = credential.SuspendedEmailTopic
	}
	return change
}

// goLive moves a draft app to live when its organization is active and has passed its business check.
func (s *service) goLive(ctx context.Context, by caller, appID int) (model.App, error) {
	return s.changeApp(ctx, by, appID, s.takeLive)
}

// takeLive is the change that moves a locked draft app to live; an app already live is left alone and any other status, or an organization that is not active and approved, is refused.
func (s *service) takeLive(ctx context.Context, tx bun.Tx, app model.App, now time.Time) (*appChange, error) {
	if app.Status == statusLive {
		return nil, nil
	}
	if app.Status != statusDraft {
		return nil, httperror.Conflict("only a draft app can go live")
	}
	org, err := s.repo.orgByID(ctx, tx, app.OrganizationID)
	if err != nil {
		return nil, err
	}
	if org.Status != statusActive || org.KYBStatus != kybApproved {
		return nil, httperror.Conflict("the organization must be active with an approved business check before an app can go live")
	}
	if err := s.repo.setAppLive(ctx, tx, app.AppID, now); err != nil {
		return nil, err
	}
	return statusChange("app.went_live", "", app.Status, statusLive), nil
}

// suspendApp moves a live app to suspended.
func (s *service) suspendApp(ctx context.Context, by caller, appID int, reason string) (model.App, error) {
	reason, err := requiredText("reason", reason)
	if err != nil {
		return model.App{}, err
	}
	return s.moveApp(ctx, by, appID, statusSuspended, "app.suspended", reason, statusLive)
}

// unsuspendApp moves a suspended app back to live.
func (s *service) unsuspendApp(ctx context.Context, by caller, appID int) (model.App, error) {
	return s.moveApp(ctx, by, appID, statusLive, "app.unsuspended", "", statusSuspended)
}

// closeApp closes an app for good from any other status.
func (s *service) closeApp(ctx context.Context, by caller, appID int, reason string) (model.App, error) {
	reason, err := requiredText("reason", reason)
	if err != nil {
		return model.App{}, err
	}
	return s.moveApp(ctx, by, appID, statusClosed, "app.closed", reason, statusDraft, statusLive, statusSuspended)
}

// CloseApp closes an app for good in the name of one of its business's console users, through the same steps as a staff close; an app already closed is left alone.
func CloseApp(ctx context.Context, db *bun.DB, actor audit.Actor, appID int, reason string) (model.App, error) {
	return newService(db).closeApp(ctx, caller{Actor: actor}, appID, reason)
}

// pauseSigning switches on an app's kill switch in the caller's name; an app that is already paused is left alone.
func (s *service) pauseSigning(ctx context.Context, by caller, appID int, reason string) (model.App, error) {
	reason, err := requiredText("reason", reason)
	if err != nil {
		return model.App{}, err
	}
	return s.changeApp(ctx, by, appID, func(ctx context.Context, tx bun.Tx, app model.App, now time.Time) (*appChange, error) {
		if app.SigningPausedAt != nil {
			return nil, nil
		}
		if err := s.repo.pauseSigning(ctx, tx, app.AppID, by.User.ID, reason, now); err != nil {
			return nil, err
		}
		return signingChange(by, app, now, credential.EventAppSigningPaused, reason, true), nil
	})
}

// resumeSigning switches off an app's kill switch whoever switched it on; an app that is not paused is left alone.
func (s *service) resumeSigning(ctx context.Context, by caller, appID int) (model.App, error) {
	return s.changeApp(ctx, by, appID, func(ctx context.Context, tx bun.Tx, app model.App, now time.Time) (*appChange, error) {
		if app.SigningPausedAt == nil {
			return nil, nil
		}
		if err := s.repo.resumeSigning(ctx, tx, app.AppID, now); err != nil {
			return nil, err
		}
		return signingChange(by, app, *app.SigningPausedAt, credential.EventAppSigningResumed, "", false), nil
	})
}

// signingChange describes the kill switch of an app being switched on or off, announced and emailed in the same shape the console uses.
func signingChange(by caller, app model.App, pausedAt time.Time, event, reason string, paused bool) *appChange {
	message := credential.SigningEvent{AppID: app.PublicID, ActorType: by.Actor.Type, ActorID: by.Actor.ID, Reason: reason}
	emailTopic := credential.SigningResumedEmailTopic
	if paused {
		message.PausedAt = &pausedAt
		emailTopic = credential.SigningPausedEmailTopic
	}
	return &appChange{
		Action:     event,
		Topic:      event,
		Reason:     reason,
		Before:     map[string]bool{"signing_paused": !paused},
		After:      map[string]bool{"signing_paused": paused},
		Message:    message,
		Key:        credential.SigningDedupeKey(app.PublicID, pausedAt),
		EmailTopic: emailTopic,
	}
}

// listCapabilities returns every capability row of one app.
func (s *service) listCapabilities(ctx context.Context, app model.App) ([]model.AppCapability, error) {
	return s.repo.listCapabilities(ctx, s.db, app.AppID)
}

// listQueue returns one page of capability rows in a status across all apps, oldest request first, and the cursor for the next page.
func (s *service) listQueue(ctx context.Context, status, cursor string, limit int) ([]CapabilityView, string, error) {
	after, err := s.queueCursor(ctx, cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.repo.listCapabilityQueue(ctx, s.db, status, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	more := len(rows) > limit
	if more {
		rows = rows[:limit]
	}
	appIDs := make([]int, 0, len(rows))
	for _, row := range rows {
		appIDs = append(appIDs, row.AppID)
	}
	publicIDs, err := s.appPublicIDs(ctx, appIDs)
	if err != nil {
		return nil, "", err
	}
	views := make([]CapabilityView, 0, len(rows))
	for _, row := range rows {
		views = append(views, capabilityView(row, publicIDs[row.AppID]))
	}
	if !more {
		return views, "", nil
	}
	last := views[len(views)-1]
	next, err := json.Marshal(queueToken{RequestedAt: last.RequestedAt, AppID: last.AppID, Capability: last.Capability})
	if err != nil {
		return nil, "", fmt.Errorf("platform: encode queue cursor: %w", err)
	}
	return views, base64.RawURLEncoding.EncodeToString(next), nil
}

// queueCursor decodes a review queue cursor and finds the internal id of the app it names.
func (s *service) queueCursor(ctx context.Context, cursor string) (*queueCursor, error) {
	if cursor == "" {
		return nil, nil
	}
	invalid := httperror.BadRequest("cursor must be a value returned as next")
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, invalid
	}
	var token queueToken
	if err := json.Unmarshal(raw, &token); err != nil {
		return nil, invalid
	}
	app, err := s.repo.appByPublicID(ctx, s.db, token.AppID)
	if exists, err := found(err); err != nil {
		return nil, err
	} else if !exists {
		return nil, invalid
	}
	return &queueCursor{RequestedAt: token.RequestedAt, AppID: app.AppID, Capability: token.Capability}, nil
}

// checkDecision makes sure a decision names a real capability, gives a reason when it restricts, and holds valid values.
func checkDecision(capability string, req DecisionRequest) error {
	if !slices.Contains(capabilities, capability) {
		return httperror.NotFound("capability not found")
	}
	if req.PlatformStatus == capabilityRestricted && req.Reason == nil {
		return httperror.Unprocessable("reason is required when a capability is restricted")
	}
	if err := checkLeverage("max_leverage_ceiling", req.MaxLeverageCeiling); err != nil {
		return err
	}
	for _, j := range req.Jurisdictions {
		if !jurisdictionPattern.MatchString(j) {
			return httperror.Unprocessable("jurisdictions must be upper case country codes such as NG or US-NY")
		}
	}
	return nil
}

// decide records the platform's decision on one capability of an app, switches the matching product off when it is restricted, and has a new restriction or its lifting sent as a webhook and emailed.
func (s *service) decide(ctx context.Context, by caller, app model.App, capability string, req DecisionRequest) (model.AppCapability, error) {
	if err := checkDecision(capability, req); err != nil {
		return model.AppCapability{}, err
	}
	var out model.AppCapability
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if err := s.repo.ensureCapability(ctx, tx, app.AppID, capability); err != nil {
			return err
		}
		before, err := s.repo.capability(ctx, tx, app.AppID, capability, true)
		if err != nil {
			return err
		}
		out = before
		after := decided(before, req)
		if sameDecision(before, after) {
			return nil
		}
		now := store.Now()
		after.DecidedBy, after.DecidedAt, after.UpdatedAt = &by.User.ID, &now, now
		if err := s.repo.saveDecision(ctx, tx, &after); err != nil {
			return err
		}
		out = after
		target := app.PublicID.String() + ":" + capability
		events := withPlatform(audit.App(app.AppID, by.Actor, "app.capability_decided", targetCapability, target).
			With(decisionState(before), decisionState(after)).
			Because(value(after.Reason)))
		disabled := false
		if after.PlatformStatus != statusActive {
			if disabled, err = s.repo.disableProduct(ctx, tx, app.AppID, capability, now); err != nil {
				return err
			}
		}
		if disabled {
			events = append(events, audit.App(app.AppID, by.Actor, "app.product_disabled", targetProduct, target).
				With(map[string]bool{"enabled": true}, map[string]bool{"enabled": false}).
				Because("the capability is no longer active"))
		}
		if err := record(ctx, tx, events...); err != nil {
			return err
		}
		state := decisionState(after)
		state["product_disabled"] = disabled
		message := appMessage{AppID: app.PublicID, Action: "app.capability_decided", Reason: value(after.Reason), After: state, OccurredAt: now}
		key := fmt.Sprintf("%s:%d", target, now.UnixMicro())
		if err := outbox.Enqueue(ctx, tx, app.AppID, topicCapabilityDecided, key, message); err != nil {
			return err
		}
		if after.PlatformStatus == before.PlatformStatus {
			return nil
		}
		if err := credential.QueueProductEvent(ctx, tx, app, after, key); err != nil {
			return err
		}
		return outbox.Enqueue(ctx, tx, app.AppID, credential.CapabilityEmailTopic, key, credential.CapabilityEmail{
			Capability: capability, Status: after.PlatformStatus, Reason: value(after.Reason),
			MaxLeverage: after.MaxLeverageCeiling, Jurisdictions: after.Jurisdictions, At: now,
		})
	})
	return out, err
}

// decided returns the capability row as it would be once the decision is applied.
func decided(before model.AppCapability, req DecisionRequest) model.AppCapability {
	after := before
	after.PlatformStatus = req.PlatformStatus
	after.MaxLeverageCeiling = req.MaxLeverageCeiling
	after.Jurisdictions = nil
	if len(req.Jurisdictions) > 0 {
		after.Jurisdictions = slices.Clone(req.Jurisdictions)
	}
	after.EvidenceRef = req.EvidenceRef
	after.Reason = req.Reason
	return after
}

// sameDecision reports whether two capability rows hold the same decision.
func sameDecision(a, b model.AppCapability) bool {
	return a.PlatformStatus == b.PlatformStatus &&
		store.SameDecimal(a.MaxLeverageCeiling, b.MaxLeverageCeiling) &&
		slices.Equal(a.Jurisdictions, b.Jurisdictions) &&
		sameText(a.EvidenceRef, b.EvidenceRef) &&
		sameText(a.Reason, b.Reason)
}

// decisionState is the decision part of a capability row that is written to the audit trail and the queue.
func decisionState(row model.AppCapability) map[string]any {
	return map[string]any{
		"capability":           row.Capability,
		"platform_status":      row.PlatformStatus,
		"max_leverage_ceiling": row.MaxLeverageCeiling,
		"jurisdictions":        row.Jurisdictions,
		"evidence_ref":         row.EvidenceRef,
		"decided_by":           row.DecidedBy,
	}
}

// value returns the text behind a pointer, or empty text when there is none.
func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
