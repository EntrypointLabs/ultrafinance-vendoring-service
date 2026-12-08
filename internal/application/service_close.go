// Closes an app from the console when the business asks to delete it. The app's name must be sent back to confirm, and
// the wallet must report nothing left in the app's treasury, fee revenue or payouts on hold. Closing is final and goes
// through the same steps as a staff close; an app that is already closed is returned as it is.

package application

import (
	"context"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/platform"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/walletapi"
)

// closeReason is recorded as the reason when the business does not give one.
const closeReason = "deleted by the business from the console"

// closeApp closes the app for good once its name is confirmed and the wallet holds nothing for it.
func (s *service) closeApp(ctx context.Context, wallet *upstream.Client, app model.App, by caller, req closeRequest) (model.App, error) {
	if app.Status == statusClosed {
		return app, nil
	}
	if strings.TrimSpace(req.Confirm) != app.Name {
		return model.App{}, httperror.Unprocessable("confirm must be the app's name exactly")
	}
	if err := requireEmptyTreasury(ctx, wallet, app.AppID); err != nil {
		return model.App{}, err
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = closeReason
	}
	return platform.CloseApp(ctx, s.db, by.actor, app.AppID, reason)
}

// requireEmptyTreasury refuses while the wallet holds any treasury, fee revenue or payout on hold for the app.
func requireEmptyTreasury(ctx context.Context, wallet *upstream.Client, appID int) error {
	treasury, err := walletapi.Treasury(ctx, wallet, appID)
	if err != nil {
		return err
	}
	for _, b := range treasury.Balances {
		for _, amount := range []string{b.Treasury, b.FeeRevenue, b.HeldForPayouts} {
			if amount == "" {
				continue
			}
			value, err := decimal.NewFromString(amount)
			if err != nil || !value.IsZero() {
				return httperror.Conflict("withdraw the app's funds before deleting it; " + b.Unit + " still has a balance")
			}
		}
	}
	return nil
}
