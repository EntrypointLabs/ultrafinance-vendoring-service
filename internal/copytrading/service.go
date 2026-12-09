// Package copytrading lets a business run copy trading in its app. Its rules share names, states and limits, and small
// checks: whether the app has copy trading switched on, which settings are in force, whether a customer is active and
// clear of risk review, and whether numbers, public names and reason codes fit their database columns.
package copytrading

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These are where routing counts an app's copy orders, the volume shown when it sends none, and the days a volume read may cover.
const (
	copyVolumePath    = "/v1/internal/copy-volume"
	noVolume          = "0.00"
	defaultVolumeDays = 30
	maxVolumeDays     = 90
)

// These are the product names stored in app_product and app_capability.
const (
	productCopyTrading = "copy_trading"
	productPerps       = "perps"
	productSpot        = "spot"
	productPredictions = "predictions"
)

// These are the states a trader can be in.
const (
	traderInReview = "in_review"
	traderListed   = "listed"
	traderPaused   = "paused"
	traderDelisted = "delisted"
)

// These are the states a follow can be in.
const (
	followActive  = "active"
	followPaused  = "paused"
	followStopped = "stopped"
)

// These are the ways a follow can size its copies and the way new traders get listed without review.
const (
	modeProportional = "proportional"
	modeRatio        = "ratio"
	modeFixed        = "fixed"
	approvalAuto     = "auto"
)

// These are the customer states a trader or copier must be in.
const (
	customerActive = "active"
	riskClear      = "clear"
)

// These are the audit target names, queue topics and the reason given to follows of a delisted trader.
const (
	targetSettings       = "copy_settings"
	targetTrader         = "copy_trader"
	targetFollow         = "copy_follow"
	topicTraderListed    = "copy.trader.listed"
	topicFollowStarted   = "copy.follow.started"
	topicFollowStopped   = "copy.follow.stopped"
	reasonTraderDelisted = "trader_delisted"
)

// These are the size limits of the text and number columns the package writes.
const (
	nameMinLen     = 3
	nameMaxLen     = 24
	maxWholeUSD    = 999_999_999_999_999_999
	maxLeverageX10 = 99_999
	maxRatioX10000 = 99_999_999
)

var errNotEnabled = httperror.Unprocessable("copy trading is not enabled for this app")

var errNoSettings = httperror.Unprocessable("copy trading settings have not been saved for this app")

var errNameTaken = httperror.Conflict("this public name is already taken")

// caller says which app a request is about and who sent it.
type caller struct {
	appID  int
	actor  audit.Actor
	userID *uuid.UUID
}

// service holds the copy trading rules and runs each change in one transaction.
type service struct {
	db      *bun.DB
	routing *upstream.Client
}

// volume asks routing how much of the app's copy trading was placed or skipped over the last days and works out the share that was placed.
func (s *service) volume(ctx context.Context, appID, days int) (volumeResponse, error) {
	query := url.Values{"app_id": {strconv.Itoa(appID)}, "days": {strconv.Itoa(days)}}
	var got routingVolume
	if err := s.routing.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: copyVolumePath, Query: query}, &got); err != nil {
		return volumeResponse{}, err
	}
	out := volumeResponse{Days: days, CopiedVolumeUSD: got.CopiedVolumeUSD, CopiedOrders: got.CopiedOrders, SkippedOrders: got.SkippedOrders}
	if out.CopiedVolumeUSD == "" {
		out.CopiedVolumeUSD = noVolume
	}
	if total := got.CopiedOrders + got.SkippedOrders; total > 0 {
		share := decimal.NewFromInt(got.CopiedOrders * 100).Div(decimal.NewFromInt(total)).StringFixed(1)
		out.CopiedSharePct = &share
	}
	return out, nil
}

// requireEnabled returns an error unless the app has switched copy trading on.
func (s *service) requireEnabled(ctx context.Context, appID int) error {
	products, err := enabledProducts(ctx, s.db, appID)
	if err != nil {
		return err
	}
	if !slices.Contains(products, productCopyTrading) {
		return errNotEnabled
	}
	return nil
}

// rulesInForce returns the settings in force for the app, or a clear error when none have been saved.
func rulesInForce(ctx context.Context, db bun.IDB, appID int) (model.CopySettings, error) {
	settings, err := settingsInForce(ctx, db, appID)
	if errors.Is(err, store.ErrNotFound) {
		return settings, errNoSettings
	}
	return settings, err
}

// eligibleCustomer returns an error unless the customer is active and has no open risk concern.
func eligibleCustomer(c model.Customer) error {
	if c.Status != customerActive {
		return httperror.Unprocessable("the customer is not active")
	}
	if c.RiskState != riskClear {
		return httperror.Unprocessable("the customer is under risk review")
	}
	return nil
}

// notFoundAs replaces a missing row error with the given message and leaves other errors as they are.
func notFoundAs(err error, message string) error {
	if errors.Is(err, store.ErrNotFound) {
		return httperror.NotFound(message)
	}
	return err
}

// usdRule builds the check for a dollar amount of zero or more with two decimal places.
func usdRule(name string, value *decimal.Decimal) httpapi.DecimalRule {
	return httpapi.DecimalRule{Name: name, Value: value, Min: decimal.Zero, Max: decimal.NewFromInt(maxWholeUSD), Places: 2}
}

// leverageRule builds the check for a leverage above zero with one decimal place.
func leverageRule(name string, value *decimal.Decimal) httpapi.DecimalRule {
	return httpapi.DecimalRule{Name: name, Value: value, Min: decimal.New(1, -1), Max: decimal.New(maxLeverageX10, -1), Places: 1}
}

// cleanName trims a public name and checks its length and that it has no hidden characters.
func cleanName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(name)
	if n < nameMinLen || n > nameMaxLen {
		return "", httperror.Unprocessable("public_name must be between 3 and 24 characters")
	}
	if strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", httperror.Unprocessable("public_name may only contain visible characters")
	}
	return name, nil
}

// olderThan reports whether a moment is at least the given number of days in the past.
func olderThan(at time.Time, days int) bool {
	return !at.After(store.Now().AddDate(0, 0, -days))
}
