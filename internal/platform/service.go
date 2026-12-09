// Package platform holds the staff rules for staff members and organizations, plus helpers the other files share. Each
// change runs in one transaction with its audit event, and a repeat that changes nothing writes nothing. Nobody can
// change their own role or disable themselves, and at least one active admin always remains. Organization
// status moves follow a fixed list, and changes to an organization are also copied to the platform trail.
package platform

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/businesscheck"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/notice"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// maxLeverage is the largest leverage value the leverage columns can hold.
var maxLeverage = decimal.RequireFromString("9999.9")

// service applies the staff rules and runs each change in one transaction together with its audit events.
type service struct {
	db   *bun.DB
	repo repository
}

// caller is the staff member behind a request and how they appear in the audit trail.
type caller struct {
	User  model.PlatformUser
	Actor audit.Actor
}

// newService returns a service that works on the given database.
func newService(db *bun.DB) *service {
	return &service{db: db}
}

// has reports whether the caller holds one of the given roles; an admin always does.
func (c caller) has(roles ...string) bool {
	return c.User.Role == authn.StaffAdmin || slices.Contains(roles, c.User.Role)
}

// record writes the given audit events in order.
func record(ctx context.Context, tx bun.IDB, events ...audit.Event) error {
	for _, e := range events {
		if err := audit.Record(ctx, tx, e); err != nil {
			return err
		}
	}
	return nil
}

// withPlatform returns a tenant's event followed by a copy of it for the platform trail.
func withPlatform(scoped audit.Event) []audit.Event {
	copied := scoped
	copied.ScopeType, copied.ScopeID = audit.ScopePlatform, 0
	return []audit.Event{scoped, copied}
}

// afterID turns the public id a page starts after into the internal id it stands for.
func afterID(page store.Page, lookup func(publicID uuid.UUID) (int, error)) (int, error) {
	if page.After == uuid.Nil {
		return 0, nil
	}
	id, err := lookup(page.After)
	if errors.Is(err, store.ErrNotFound) {
		return 0, httperror.BadRequest("after must be an id returned as next")
	}
	return id, err
}

// requiredText trims a text field and refuses it when nothing is left.
func requiredText(name, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", httperror.Unprocessable(name + " is required")
	}
	return v, nil
}

// checkLeverage makes sure an optional leverage value is positive, fits the column and has at most one decimal place.
func checkLeverage(name string, v *decimal.Decimal) error {
	if v == nil {
		return nil
	}
	if !v.IsPositive() || v.GreaterThan(maxLeverage) || !v.Equal(v.Round(1)) {
		return httperror.Unprocessable(name + " must be above 0, at most 9999.9 and have at most one decimal place")
	}
	return nil
}

// sameText reports whether two optional texts hold the same value.
func sameText(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// staffState is the part of a staff member that is written to the audit trail.
func staffState(u model.PlatformUser) map[string]string {
	return map[string]string{"subject": u.Subject, "email": u.Email, "full_name": u.FullName, "role": u.Role, "status": u.Status}
}

// staffSubject returns the sign-in subject a staff member is found by: the one given, or their id when none is given.
func staffSubject(id uuid.UUID, subject string) string {
	return cmp.Or(strings.TrimSpace(subject), id.String())
}

// listStaff returns one page of staff members.
func (s *service) listStaff(ctx context.Context, f staffFilter, page store.Page) ([]model.PlatformUser, error) {
	return s.repo.listStaff(ctx, s.db, f, page)
}

// createStaff adds a staff member; an identical repeat returns the existing row and a clash on id, subject or email is refused.
func (s *service) createStaff(ctx context.Context, by caller, req CreateStaffRequest) (model.PlatformUser, bool, error) {
	fullName, err := requiredText("full_name", req.FullName)
	if err != nil {
		return model.PlatformUser{}, false, err
	}
	want := model.PlatformUser{ID: req.ID, Subject: staffSubject(req.ID, req.Subject), Email: strings.ToLower(strings.TrimSpace(req.Email)), FullName: fullName, Role: req.Role}
	var out model.PlatformUser
	created := false
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		row := want
		var err error
		if created, err = s.repo.insertStaff(ctx, tx, &row); err != nil {
			return err
		}
		out, err = s.repo.staffByID(ctx, tx, want.ID, false)
		if errors.Is(err, store.ErrNotFound) {
			return httperror.Conflict("a staff member with this email or sign-in subject already exists")
		}
		if err != nil {
			return err
		}
		if created {
			return audit.Record(ctx, tx, audit.Platform(by.Actor, "platform_user.created", targetPlatformUser, out.ID.String()).With(nil, staffState(out)))
		}
		if out.Subject != want.Subject || out.Email != want.Email || out.FullName != want.FullName || out.Role != want.Role {
			return httperror.Conflict("a different staff member with this id already exists")
		}
		return nil
	})
	return out, created, err
}

// updateStaff changes a staff member's name, role or status while keeping at least one active admin.
func (s *service) updateStaff(ctx context.Context, by caller, id uuid.UUID, req UpdateStaffRequest) (model.PlatformUser, error) {
	var out model.PlatformUser
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		admins, err := s.repo.lockActiveAdmins(ctx, tx)
		if err != nil {
			return err
		}
		before, err := s.repo.staffByID(ctx, tx, id, true)
		if err != nil {
			return err
		}
		after, err := staffAfter(before, req)
		if err != nil {
			return err
		}
		out = before
		if after.FullName == before.FullName && after.Role == before.Role && after.Status == before.Status {
			return nil
		}
		if err := checkStaffChange(by, before, after, len(admins)); err != nil {
			return err
		}
		after.UpdatedAt = store.Now()
		if err := s.repo.updateStaff(ctx, tx, &after); err != nil {
			return err
		}
		out = after
		return audit.Record(ctx, tx, audit.Platform(by.Actor, "platform_user.updated", targetPlatformUser, id.String()).With(staffState(before), staffState(after)))
	})
	return out, err
}

// staffAfter returns the staff member as it would be once the requested changes are applied.
func staffAfter(before model.PlatformUser, req UpdateStaffRequest) (model.PlatformUser, error) {
	after := before
	if req.FullName != nil {
		name, err := requiredText("full_name", *req.FullName)
		if err != nil {
			return after, err
		}
		after.FullName = name
	}
	if req.Role != nil {
		after.Role = *req.Role
	}
	if req.Status != nil {
		after.Status = *req.Status
	}
	return after, nil
}

// checkStaffChange refuses changing your own role, disabling yourself, and demoting or disabling the last active admin.
func checkStaffChange(by caller, before, after model.PlatformUser, activeAdmins int) error {
	if before.ID == by.User.ID && after.Role != before.Role {
		return httperror.Unprocessable("you cannot change your own role")
	}
	if before.ID == by.User.ID && after.Status == statusDisabled {
		return httperror.Unprocessable("you cannot disable yourself")
	}
	wasAdmin := before.Role == authn.StaffAdmin && before.Status == statusActive
	staysAdmin := after.Role == authn.StaffAdmin && after.Status == statusActive
	if wasAdmin && !staysAdmin && activeAdmins <= 1 {
		return httperror.Conflict("the last active admin cannot be demoted or disabled")
	}
	return nil
}

// listOrgs returns organizations after the one named by the page cursor, with one extra row to show whether more follow.
func (s *service) listOrgs(ctx context.Context, f orgFilter, page store.Page) ([]model.Organization, error) {
	after, err := afterID(page, func(publicID uuid.UUID) (int, error) {
		org, err := s.repo.orgByPublicID(ctx, s.db, publicID, false)
		return org.ID, err
	})
	if err != nil {
		return nil, err
	}
	return s.repo.listOrgs(ctx, s.db, f, after, page.Limit+1)
}

// orgDetail returns one organization with its live member count and its apps.
func (s *service) orgDetail(ctx context.Context, publicID uuid.UUID) (OrgDetailView, error) {
	org, err := s.repo.orgByPublicID(ctx, s.db, publicID, false)
	if err != nil {
		return OrgDetailView{}, err
	}
	members, err := s.repo.countMembers(ctx, s.db, org.ID)
	if err != nil {
		return OrgDetailView{}, err
	}
	apps, err := s.repo.appsOfOrg(ctx, s.db, org.ID)
	if err != nil {
		return OrgDetailView{}, err
	}
	view := OrgDetailView{OrgView: orgView(org), MemberCount: members, Apps: make([]AppView, 0, len(apps))}
	for _, app := range apps {
		view.Apps = append(view.Apps, appView(app, org.PublicID))
	}
	return view, nil
}

// setOrgStatus moves an organization to a new status when the move is allowed; a repeat of the current status changes nothing.
func (s *service) setOrgStatus(ctx context.Context, by caller, publicID uuid.UUID, req OrgStatusRequest) (model.Organization, error) {
	reason, err := requiredText("reason", req.Reason)
	if err != nil {
		return model.Organization{}, err
	}
	var out model.Organization
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		org, err := s.repo.orgByPublicID(ctx, tx, publicID, true)
		if err != nil {
			return err
		}
		out = org
		if org.Status == req.Status {
			return nil
		}
		if err := checkOrgMove(org, req.Status); err != nil {
			return err
		}
		now := store.Now()
		if err := s.repo.setOrgStatus(ctx, tx, org.ID, org.Status, req.Status, now); err != nil {
			return err
		}
		out.Status, out.UpdatedAt = req.Status, now
		event := audit.Org(org.ID, by.Actor, "organization.status_changed", targetOrganization, org.PublicID.String()).
			With(map[string]string{"status": org.Status}, map[string]string{"status": req.Status}).
			Because(reason)
		return record(ctx, tx, withPlatform(event)...)
	})
	return out, err
}

// checkOrgMove reports whether an organization may move from its current status to the wanted one.
func checkOrgMove(org model.Organization, to string) error {
	switch {
	case org.Status == statusClosed:
		return httperror.Conflict("a closed organization cannot be reopened")
	case to == statusClosed:
		return nil
	case org.Status == statusPending && to == statusActive:
		if org.KYBStatus != kybApproved {
			return httperror.Conflict("the organization's business check must be approved before it can be activated")
		}
		return nil
	case org.Status == statusActive && to == statusSuspended, org.Status == statusSuspended && to == statusActive:
		return nil
	}
	return httperror.Conflict("an organization cannot move from " + org.Status + " to " + to)
}

// setOrgKYB records the outcome of an organization's business check, tells its apps by webhook when the status changed and has a new approval or rejection emailed to its owners; an approval also opens the organization for business, and a repeat of the same values changes nothing.
func (s *service) setOrgKYB(ctx context.Context, by caller, publicID uuid.UUID, req OrgKYBRequest) (model.Organization, error) {
	reason := strings.TrimSpace(req.Reason)
	if req.KYBStatus == kybRejected && reason == "" {
		return model.Organization{}, httperror.Unprocessable("reason is required when a business check is rejected")
	}
	var out model.Organization
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		org, err := s.repo.orgByPublicID(ctx, tx, publicID, true)
		if err != nil {
			return err
		}
		caseRef := org.KYBCaseRef
		if req.KYBCaseRef != nil {
			ref, err := requiredText("kyb_case_ref", *req.KYBCaseRef)
			if err != nil {
				return err
			}
			caseRef = &ref
		}
		out, err = s.applyKYB(ctx, tx, by, org, req.KYBStatus, caseRef, reason)
		return err
	})
	return out, err
}

// applyKYB saves a new business check outcome on a locked organization with its audit events and email, brings the organization's own check in line and, on an approval, opens the organization for business; the same outcome again changes nothing.
func (s *service) applyKYB(ctx context.Context, tx bun.Tx, by caller, org model.Organization, status string, caseRef *string, reason string) (model.Organization, error) {
	out := org
	if org.KYBStatus == status && sameText(org.KYBCaseRef, caseRef) {
		return out, nil
	}
	now := store.Now()
	if err := s.repo.setOrgKYB(ctx, tx, org.ID, status, caseRef, now); err != nil {
		return out, err
	}
	out.KYBStatus, out.KYBCaseRef, out.UpdatedAt = status, caseRef, now
	event := audit.Org(org.ID, by.Actor, "organization.kyb_updated", targetOrganization, org.PublicID.String()).
		With(kybState(org), kybState(out)).
		Because(reason)
	if err := record(ctx, tx, withPlatform(event)...); err != nil {
		return out, err
	}
	if err := credential.QueueBusinessCheckEvent(ctx, tx, out, org.KYBStatus); err != nil {
		return out, err
	}
	if org.KYBStatus != status {
		if err := businesscheck.RecordOutcome(ctx, tx, org.ID, status, reason, by.User.ID, now); err != nil {
			return out, err
		}
	}
	if err := queueKYBEmail(ctx, tx, org, out, reason); err != nil || status != kybApproved {
		return out, err
	}
	return s.openForBusiness(ctx, tx, by, out, now)
}

// openForBusiness activates a pending organization whose business check was approved and takes each of its draft apps live, so its live keys start working.
func (s *service) openForBusiness(ctx context.Context, tx bun.Tx, by caller, org model.Organization, now time.Time) (model.Organization, error) {
	if org.Status == statusPending {
		if err := s.repo.setOrgStatus(ctx, tx, org.ID, statusPending, statusActive, now); err != nil {
			return org, err
		}
		event := audit.Org(org.ID, by.Actor, "organization.status_changed", targetOrganization, org.PublicID.String()).
			With(map[string]string{"status": statusPending}, map[string]string{"status": statusActive}).
			Because(reasonCheckApproved)
		if err := record(ctx, tx, withPlatform(event)...); err != nil {
			return org, err
		}
		org.Status = statusActive
	}
	if org.Status != statusActive {
		return org, nil
	}
	apps, err := s.repo.appsOfOrg(ctx, tx, org.ID)
	if err != nil {
		return org, err
	}
	for _, app := range apps {
		if app.Status != statusDraft {
			continue
		}
		if _, err := s.changeAppIn(ctx, tx, by, app.AppID, s.takeLive); err != nil {
			return org, err
		}
	}
	return org, nil
}

// queueKYBEmail queues the email telling an organization's owners that its business check was newly approved or rejected, once per outcome.
func queueKYBEmail(ctx context.Context, tx bun.IDB, before, after model.Organization, reason string) error {
	names := map[string]string{kybApproved: email.BusinessVerified, kybRejected: email.BusinessRejected}
	name, decided := names[after.KYBStatus]
	if !decided || after.KYBStatus == before.KYBStatus {
		return nil
	}
	data := map[string]any{
		"Org":       after.DisplayName,
		"LegalName": after.LegalName,
		"Country":   after.CountryOfRegistration,
		"Why":       reason,
		"At":        email.FormatTime(after.UpdatedAt.UTC()),
	}
	key := fmt.Sprintf("%s:%d", after.PublicID, after.UpdatedAt.UnixMicro())
	return notice.ToOwners(ctx, tx, after.ID, name, key, data)
}

// kybState is the business check part of an organization that is written to the audit trail.
func kybState(org model.Organization) map[string]any {
	return map[string]any{"kyb_status": org.KYBStatus, "kyb_case_ref": org.KYBCaseRef}
}
