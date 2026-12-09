// Staff rules for the market catalog, access grants, audit trails and usage. A spot market's leverage limit is always
// 1, and any staff change marks a market staff owned so the sync leaves it alone unless handed back. A grant needs an
// approver other than its holder, lasts at most eight hours, and write access needs risk, compliance or admin. Trail
// checks recompute each hash in one read-only snapshot and report the first broken event or head.

package platform

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"regexp"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// maxGrantLifetime is the longest a break-glass access grant may last.
const maxGrantLifetime = 8 * time.Hour

// periodLayout is how a usage month is written in the URL.
const periodLayout = "2006-01"

// venuePattern matches the venue names the market catalog accepts.
var venuePattern = regexp.MustCompile(`^[a-z0-9_]{2,32}$`)

// spotLeverage is the only venue leverage limit a spot market may have, since spot trades never borrow.
var spotLeverage = decimal.NewFromInt(1)

// trail names one audit chain by its kind and the internal id of its owner.
type trail struct {
	ScopeType string
	ScopeID   int
}

// listMarkets returns one page of the market catalog.
func (s *service) listMarkets(ctx context.Context, f marketFilter, page store.Page) ([]model.Market, error) {
	return s.repo.listMarkets(ctx, s.db, f, page)
}

// createMarket adds a staff owned market; an identical repeat returns the row, taking it from the sync, and a different one is refused.
func (s *service) createMarket(ctx context.Context, by caller, req CreateMarketRequest) (model.Market, bool, error) {
	symbol, err := requiredText("symbol", req.Symbol)
	if err != nil {
		return model.Market{}, false, err
	}
	if !venuePattern.MatchString(req.Venue) {
		return model.Market{}, false, httperror.Unprocessable("venue must be 2 to 32 lower case letters, digits or underscores")
	}
	if err := checkLeverage("venue_max_leverage", req.VenueMaxLeverage); err != nil {
		return model.Market{}, false, err
	}
	limit, err := productLeverage(req.Product, req.VenueMaxLeverage)
	if err != nil {
		return model.Market{}, false, err
	}
	var out model.Market
	created := false
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		row := model.Market{ID: store.NewID(), Venue: req.Venue, Product: req.Product, Symbol: symbol, VenueMaxLeverage: limit, StatusSource: model.MarketSourceStaff}
		var err error
		if created, err = s.repo.insertMarket(ctx, tx, &row); err != nil {
			return err
		}
		if out, err = s.repo.marketByKey(ctx, tx, req.Venue, req.Product, symbol); err != nil {
			return err
		}
		if created {
			return audit.Record(ctx, tx, audit.Platform(by.Actor, "market.created", targetMarket, out.ID.String()).With(nil, marketView(out)))
		}
		if !store.SameDecimal(out.VenueMaxLeverage, limit) {
			return httperror.Conflict("this market already exists with a different venue leverage limit")
		}
		if out.StatusSource == model.MarketSourceStaff {
			return nil
		}
		before := out
		out.StatusSource, out.UpdatedAt = model.MarketSourceStaff, store.Now()
		if err := s.repo.updateMarket(ctx, tx, &out); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Platform(by.Actor, "market.updated", targetMarket, out.ID.String()).With(marketView(before), marketView(out)))
	})
	return out, created, err
}

// updateMarket changes a market's status or leverage and marks it staff owned unless handed back to the sync; product never changes.
func (s *service) updateMarket(ctx context.Context, by caller, id uuid.UUID, req UpdateMarketRequest) (model.Market, error) {
	if err := checkLeverage("venue_max_leverage", req.VenueMaxLeverage); err != nil {
		return model.Market{}, err
	}
	var out model.Market
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		before, err := s.repo.marketByID(ctx, tx, id, true)
		if err != nil {
			return err
		}
		out = before
		if req.Product != nil && *req.Product != before.Product {
			return httperror.Unprocessable("the product of a market cannot be changed")
		}
		limit, err := productLeverage(before.Product, req.VenueMaxLeverage)
		if err != nil {
			return err
		}
		after := before
		if req.Status != nil {
			after.Status = *req.Status
		}
		if req.VenueMaxLeverage != nil {
			after.VenueMaxLeverage = limit
		}
		after.StatusSource = model.MarketSourceStaff
		if req.StatusSource != nil {
			after.StatusSource = *req.StatusSource
		}
		if after.StatusSource == model.MarketSourceSync {
			after.MissingCount = 0
		}
		if after.Status == before.Status && store.SameDecimal(after.VenueMaxLeverage, before.VenueMaxLeverage) && after.StatusSource == before.StatusSource {
			return nil
		}
		after.UpdatedAt = store.Now()
		if err := s.repo.updateMarket(ctx, tx, &after); err != nil {
			return err
		}
		out = after
		return audit.Record(ctx, tx, audit.Platform(by.Actor, "market.updated", targetMarket, id.String()).With(marketView(before), marketView(after)))
	})
	return out, err
}

// productLeverage returns the venue leverage limit a market of this product keeps: spot is always 1 and refuses any other value.
func productLeverage(product string, v *decimal.Decimal) (*decimal.Decimal, error) {
	if product != productSpot {
		return v, nil
	}
	if v != nil && !v.Equal(spotLeverage) {
		return nil, httperror.Unprocessable("venue_max_leverage of a spot market must be 1")
	}
	one := spotLeverage
	return &one, nil
}

// checkGrant applies the two-person rule, the eight hour cap and the rule on who may approve write access.
func checkGrant(by caller, req CreateGrantRequest) error {
	if req.PlatformUserID == by.User.ID {
		return httperror.Unprocessable("access must be approved by a different person than the one receiving it")
	}
	if req.ExpiresIn <= 0 || req.ExpiresIn > int64(maxGrantLifetime/time.Second) {
		return httperror.Unprocessable("expires_in must be between 1 second and 8 hours, in seconds")
	}
	if req.Scope == authn.GrantWrite && !by.has(authn.StaffRisk, authn.StaffCompliance) {
		return httperror.Forbidden("write access can only be approved by risk, compliance or admin staff")
	}
	return nil
}

// createGrant approves a colleague's time-limited access to one app's data, with the caller as the approver, and has the app's owners emailed.
func (s *service) createGrant(ctx context.Context, by caller, req CreateGrantRequest) (GrantView, error) {
	reason, err := requiredText("reason", req.Reason)
	if err != nil {
		return GrantView{}, err
	}
	ticket, err := requiredText("ticket_ref", req.TicketRef)
	if err != nil {
		return GrantView{}, err
	}
	if err := checkGrant(by, req); err != nil {
		return GrantView{}, err
	}
	var out GrantView
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		grantee, err := s.repo.staffByID(ctx, tx, req.PlatformUserID, false)
		if exists, err := found(err); err != nil {
			return err
		} else if !exists || grantee.Status != statusActive {
			return httperror.Unprocessable("the person receiving access must be an active staff member")
		}
		app, err := s.repo.appByPublicID(ctx, tx, req.AppID)
		if exists, err := found(err); err != nil {
			return err
		} else if !exists {
			return httperror.Unprocessable("app not found")
		}
		now := store.Now()
		row := model.PlatformAccessGrant{
			ID:             store.NewID(),
			PlatformUserID: grantee.ID,
			AppID:          app.AppID,
			Scope:          req.Scope,
			Reason:         reason,
			TicketRef:      ticket,
			ApprovedBy:     by.User.ID,
			ApprovedAt:     now,
			ExpiresAt:      now.Add(time.Duration(req.ExpiresIn) * time.Second),
			CreatedAt:      now,
		}
		if err := s.repo.insertGrant(ctx, tx, &row); err != nil {
			return err
		}
		out = grantView(row, app.PublicID)
		event := audit.App(app.AppID, by.Actor, "access_grant.approved", targetGrant, row.ID.String()).With(nil, out).Because(reason)
		if err := record(ctx, tx, withPlatform(event)...); err != nil {
			return err
		}
		return outbox.Enqueue(ctx, tx, app.AppID, credential.StaffAccessEmailTopic, row.ID.String(), credential.StaffAccessEmail{
			StaffRole: grantee.Role, Scope: row.Scope, Reason: reason, TicketRef: ticket, ExpiresAt: row.ExpiresAt,
		})
	})
	return out, err
}

// listGrants returns one page of access grants and the public id of each app they are for.
func (s *service) listGrants(ctx context.Context, appPublicID, staffID uuid.UUID, live bool, page store.Page) ([]model.PlatformAccessGrant, map[int]uuid.UUID, error) {
	f := grantFilter{PlatformUserID: staffID, Live: live}
	if appPublicID != uuid.Nil {
		app, err := s.repo.appByPublicID(ctx, s.db, appPublicID)
		if err != nil {
			return nil, nil, err
		}
		f.AppID = &app.AppID
	}
	rows, err := s.repo.listGrants(ctx, s.db, f, page)
	if err != nil {
		return nil, nil, err
	}
	appIDs := make([]int, 0, len(rows))
	for _, row := range rows {
		appIDs = append(appIDs, row.AppID)
	}
	publicIDs, err := s.appPublicIDs(ctx, appIDs)
	return rows, publicIDs, err
}

// revokeGrant ends a grant early; only its approver, its holder or an admin may, and a repeat changes nothing.
func (s *service) revokeGrant(ctx context.Context, by caller, id uuid.UUID) (GrantView, error) {
	var out GrantView
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		grant, err := s.repo.grantByID(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if by.User.ID != grant.ApprovedBy && by.User.ID != grant.PlatformUserID && !by.has() {
			return httperror.Forbidden("only the approver, the holder or an admin can revoke this grant")
		}
		app, err := s.repo.appByID(ctx, tx, grant.AppID, false)
		if err != nil {
			return err
		}
		out = grantView(grant, app.PublicID)
		if grant.RevokedAt != nil {
			return nil
		}
		now := store.Now()
		if err := s.repo.revokeGrant(ctx, tx, id, now); err != nil {
			return err
		}
		out.RevokedAt = &now
		event := audit.App(app.AppID, by.Actor, "access_grant.revoked", targetGrant, id.String()).
			With(map[string]any{"revoked_at": nil}, map[string]any{"revoked_at": now})
		return record(ctx, tx, withPlatform(event)...)
	})
	return out, err
}

// trailOf finds the audit chain a request names; reading an organization's or app's trail needs a compliance or risk role.
func (s *service) trailOf(ctx context.Context, by caller, scopeType, scopeID string) (trail, error) {
	if scopeType == audit.ScopePlatform {
		return trail{ScopeType: audit.ScopePlatform}, nil
	}
	if scopeType != audit.ScopeOrg && scopeType != audit.ScopeApp {
		return trail{}, httperror.BadRequest("scope_type must be platform, org or app")
	}
	if !by.has(authn.StaffCompliance, authn.StaffRisk) {
		return trail{}, httperror.Forbidden("forbidden")
	}
	publicID, err := uuid.Parse(scopeID)
	if err != nil {
		return trail{}, httperror.BadRequest("scope_id must be the id of the organization or app")
	}
	if scopeType == audit.ScopeOrg {
		org, err := s.repo.orgByPublicID(ctx, s.db, publicID, false)
		return trail{ScopeType: scopeType, ScopeID: org.ID}, err
	}
	app, err := s.repo.appByPublicID(ctx, s.db, publicID)
	return trail{ScopeType: scopeType, ScopeID: app.AppID}, err
}

// listAudit returns one page of a trail, newest first, with the cursor for the next page and the detail when asked.
func (s *service) listAudit(ctx context.Context, t trail, f auditFilter, before int64, limit int, withDetail bool) ([]AuditEventView, string, error) {
	rows, err := s.repo.listAuditEvents(ctx, s.db, t.ScopeType, t.ScopeID, f, before, limit+1)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = strconv.FormatInt(rows[len(rows)-1].Seq, 10)
	}
	details := map[int64]*model.AuditEventDetail{}
	if withDetail {
		if details, err = s.auditDetails(ctx, t, rows); err != nil {
			return nil, "", err
		}
	}
	views := make([]AuditEventView, 0, len(rows))
	for _, row := range rows {
		views = append(views, auditEventView(row, details[row.Seq]))
	}
	return views, next, nil
}

// auditDetails loads the detail of the given events, keyed by sequence number.
func (s *service) auditDetails(ctx context.Context, t trail, events []model.AuditEvent) (map[int64]*model.AuditEventDetail, error) {
	seqs := make([]int64, 0, len(events))
	for _, e := range events {
		seqs = append(seqs, e.Seq)
	}
	rows, err := s.repo.auditDetails(ctx, s.db, t.ScopeType, t.ScopeID, seqs)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]*model.AuditEventDetail, len(rows))
	for i := range rows {
		out[rows[i].Seq] = &rows[i]
	}
	return out, nil
}

// verify recomputes the hashes of up to limit events of a trail from a sequence number and reports the first broken one, if any.
func (s *service) verify(ctx context.Context, t trail, fromSeq int64, limit int) (VerifyView, error) {
	var out VerifyView
	opts := &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	err := s.db.RunInTx(ctx, opts, func(ctx context.Context, tx bun.Tx) error {
		head, err := s.repo.chainHead(ctx, tx, t.ScopeType, t.ScopeID)
		if _, err := found(err); err != nil {
			return err
		}
		events, err := s.repo.auditRange(ctx, tx, t.ScopeType, t.ScopeID, fromSeq, limit)
		if err != nil {
			return err
		}
		prev := model.AuditEvent{Seq: fromSeq - 1, Hash: []byte{}}
		prevMissing := false
		if fromSeq > 1 && fromSeq <= head.Seq+1 {
			prev, err = s.repo.auditEvent(ctx, tx, t.ScopeType, t.ScopeID, fromSeq-1)
			exists, err := found(err)
			if err != nil {
				return err
			}
			prevMissing = !exists
		}
		out = checkChain(head, prev, events, len(events) < limit)
		if prevMissing {
			out = broken(out, fromSeq-1, "the event before the range is missing")
		}
		out.ScopeType, out.FromSeq = t.ScopeType, fromSeq
		return nil
	})
	return out, err
}

// checkChain walks events in order from the one after prev and compares each link, each hash and, at the end of the chain, the head.
func checkChain(head model.AuditChainHead, prev model.AuditEvent, events []model.AuditEvent, reachedEnd bool) VerifyView {
	view := VerifyView{HeadSeq: head.Seq, HeadHash: hex.EncodeToString(head.Hash), ReachedHead: reachedEnd, OK: true, ToSeq: prev.Seq}
	last := prev
	for _, e := range events {
		switch {
		case e.Seq != last.Seq+1:
			return broken(view, last.Seq+1, "an event is missing")
		case !bytes.Equal(e.PrevHash, last.Hash):
			return broken(view, e.Seq, "the previous hash does not match the event before")
		case !bytes.Equal(audit.Hash(e), e.Hash):
			return broken(view, e.Seq, "the stored hash does not match the content of the event")
		}
		last = e
		view.Checked++
		view.ToSeq = e.Seq
	}
	if !reachedEnd || last.Seq > head.Seq && len(events) == 0 {
		return view
	}
	switch {
	case head.Seq > last.Seq:
		return broken(view, last.Seq+1, "events recorded by the chain head are missing")
	case head.Seq < last.Seq:
		return broken(view, head.Seq+1, "events exist past the chain head")
	case !bytes.Equal(head.Hash, last.Hash):
		return broken(view, last.Seq, "the chain head does not match the last event")
	}
	return view
}

// broken marks a check result as failed at the given sequence number.
func broken(view VerifyView, seq int64, problem string) VerifyView {
	view.OK, view.FirstBrokenSeq, view.Problem = false, &seq, problem
	return view
}

// usage returns everything metered for an app in one month, written as YYYY-MM; no month means the current one.
func (s *service) usage(ctx context.Context, app model.App, period string) (UsageReport, error) {
	month := store.Now()
	if period != "" {
		parsed, err := time.Parse(periodLayout, period)
		if err != nil {
			return UsageReport{}, httperror.BadRequest("period must be a month written as YYYY-MM")
		}
		month = parsed
	}
	rows, err := s.repo.usage(ctx, s.db, app.AppID, month.Format(periodLayout)+"-01")
	if err != nil {
		return UsageReport{}, err
	}
	report := UsageReport{Period: month.Format(periodLayout), Items: make([]UsageView, 0, len(rows))}
	for _, row := range rows {
		report.Items = append(report.Items, usageView(row))
	}
	return report, nil
}
