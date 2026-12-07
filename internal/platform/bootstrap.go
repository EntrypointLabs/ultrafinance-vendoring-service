// Creates the first platform admin at startup from the configured id, sign-in subject, email and name, so there
// is someone who can add the rest of the staff; the subject defaults to the id, which is what the dev issuer signs. The insert skips a row that already exists and the audit event is written
// only when a row was really added, so running it on every start changes nothing.

package platform

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// Bootstrap creates the first platform admin from settings if one is configured; running it again changes nothing.
func Bootstrap(ctx context.Context, db *bun.DB, cfg config.Bootstrap) error {
	if cfg.AdminID == "" {
		return nil
	}
	id, err := uuid.Parse(cfg.AdminID)
	if err != nil {
		return fmt.Errorf("platform: bootstrap admin id: %w", err)
	}
	row := model.PlatformUser{
		ID:       id,
		Subject:  staffSubject(id, cfg.AdminSubject),
		Email:    strings.ToLower(strings.TrimSpace(cfg.AdminEmail)),
		FullName: strings.TrimSpace(cfg.AdminName),
		Role:     authn.StaffAdmin,
		Status:   statusActive,
	}
	if row.Email == "" || row.FullName == "" {
		return errors.New("platform: bootstrap admin needs an email and a name")
	}
	repo := repository{}
	return store.InTx(ctx, db, func(ctx context.Context, tx bun.Tx) error {
		created, err := repo.insertStaff(ctx, tx, &row)
		if err != nil {
			return fmt.Errorf("platform: bootstrap admin: %w", err)
		}
		if !created {
			return nil
		}
		actor := audit.Actor{Type: audit.ActorSystem}
		return audit.Record(ctx, tx, audit.Platform(actor, "platform_user.bootstrapped", targetPlatformUser, id.String()).With(nil, staffState(row)))
	})
}
