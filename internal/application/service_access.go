// Holds the rules for an app's trusted networks and websites. A change locks the app, refuses a closed app, and
// writes nothing when the lists are the same; otherwise it saves them, records an audit event with before and after,
// and queues the app.access_changed webhook and an email to every owner, all in one transaction. Keys are checked
// against the saved lists on every request, so a change applies at once to every replica.

package application

import (
	"context"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// setAccess replaces an app's trusted networks and websites, or changes nothing when they are already the same.
func (s *service) setAccess(ctx context.Context, app model.App, by caller, req accessRequest) (model.App, error) {
	ips, origins, err := credential.CleanAppAccess(req.AllowedIPs, req.AllowedOrigins)
	if err != nil {
		return model.App{}, err
	}
	var out model.App
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		cur, err := s.repo.lockApp(ctx, tx, app.OrganizationID, app.AppID)
		if err != nil {
			return err
		}
		if err := httpapi.RequireOpen(cur); err != nil {
			return err
		}
		out = cur
		if slices.Equal(cur.AllowedIPs, ips) && slices.Equal(cur.AllowedOrigins, origins) {
			return nil
		}
		next := cur
		next.AllowedIPs, next.AllowedOrigins, next.UpdatedAt = ips, origins, store.Now()
		if err := s.repo.saveAccess(ctx, tx, next); err != nil {
			return err
		}
		out = next
		event := audit.App(cur.AppID, by.actor, actionAccessChanged, targetApp, cur.PublicID.String()).
			With(newAccessResponse(cur), newAccessResponse(next))
		if err := audit.Record(ctx, tx, event); err != nil {
			return err
		}
		payload := credential.AccessEvent{
			AppID: cur.PublicID, AllowedIPs: newAccessResponse(next).AllowedIPs, AllowedOrigins: newAccessResponse(next).AllowedOrigins,
			ActorType: by.actor.Type, ActorID: by.actor.ID, ChangedAt: next.UpdatedAt,
		}
		key := credential.AccessDedupeKey(cur.PublicID, next.UpdatedAt)
		if err := outbox.Enqueue(ctx, tx, cur.AppID, credential.EventAppAccessChanged, key, payload); err != nil {
			return err
		}
		return outbox.Enqueue(ctx, tx, cur.AppID, credential.AccessEmailTopic, key, payload)
	})
	return out, err
}
