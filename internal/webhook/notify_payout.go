// Emails about a payout that waits for the team's approval, from the rows the wallet service queues: the people who
// may approve it are told when it is made (owners, and admins when the app's rule lets them, never the person who
// asked), and the person who asked is told once it is approved or rejected. Keys follow notify.go.

package webhook

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/notice"
)

// These are the wallet service's outbox topics for a payout that waits for approval and for its decision, and the decision that rejects.
const (
	TopicPayoutApprovalRequested = "payout_approval.requested"
	TopicPayoutApprovalDecided   = "payout_approval.decided"
	decisionRejected             = "rejected"
)

// sourceNames are the names emails give the balances a payout is paid from.
var sourceNames = map[string]string{"treasury": "Treasury", "fee_revenue": "Fee revenue"}

// payoutApprovalEvent is the part of the wallet service's payout approval rows the emails need.
type payoutApprovalEvent struct {
	Payout struct {
		Source            string `json:"source"`
		ApprovalsRequired int    `json:"approvals_required"`
	} `json:"payout"`
	Amount           string     `json:"amount"`
	Unit             string     `json:"unit"`
	Destination      string     `json:"destination"`
	RequestedBy      uuid.UUID  `json:"requested_by"`
	AdminsMayApprove bool       `json:"admins_may_approve"`
	Decision         string     `json:"decision"`
	DecidedBy        *uuid.UUID `json:"decided_by"`
	Reason           string     `json:"reason"`
	At               time.Time  `json:"at"`
}

// payoutData reads a payout approval row and returns the app, the event and what both emails show: the amount, the destination, the balance and the time.
func (d *Dispatcher) payoutData(ctx context.Context, row model.Outbox) (model.App, payoutApprovalEvent, map[string]any, error) {
	var event payoutApprovalEvent
	app, data, err := d.appEvent(ctx, row, &event)
	if err != nil {
		return app, event, nil, err
	}
	data["Amount"] = event.Amount + " " + event.Unit
	data["Destination"] = event.Destination
	data["Source"] = sourceNames[event.Payout.Source]
	data["At"] = email.FormatTime(event.At.UTC())
	return app, event, data, nil
}

// emailApprovalRequested tells everyone who may approve a waiting payout, apart from the person who asked for it, that it waits for them.
func (d *Dispatcher) emailApprovalRequested(ctx context.Context, row model.Outbox) error {
	app, event, data, err := d.payoutData(ctx, row)
	if err != nil {
		return err
	}
	if data["By"], err = d.actorName(ctx, audit.ActorConsoleUser, event.RequestedBy.String()); err != nil {
		return err
	}
	data["Needed"] = strconv.Itoa(event.Payout.ApprovalsRequired)
	roles := []string{roleOwner}
	if event.AdminsMayApprove {
		roles = append(roles, roleAdmin)
	}
	people, err := notice.Members(ctx, d.db, app.OrganizationID, roles...)
	if err != nil {
		return err
	}
	people = slices.DeleteFunc(people, func(p notice.Recipient) bool { return p.ID == event.RequestedBy })
	return d.emailPeople(ctx, row, people, email.PayoutApprovalRequested, data)
}

// emailApprovalDecided tells the person who asked for a payout that it was approved or rejected, by whom and why.
func (d *Dispatcher) emailApprovalDecided(ctx context.Context, row model.Outbox) error {
	_, event, data, err := d.payoutData(ctx, row)
	if err != nil {
		return err
	}
	if event.DecidedBy != nil {
		if data["By"], err = d.actorName(ctx, audit.ActorConsoleUser, event.DecidedBy.String()); err != nil {
			return err
		}
	}
	data["Why"] = event.Reason
	name := email.PayoutApproved
	if event.Decision == decisionRejected {
		name = email.PayoutRejected
	}
	to, err := notice.User(ctx, d.db, event.RequestedBy)
	if err != nil {
		return err
	}
	return d.emailPeople(ctx, row, to, name, data)
}
