// Request and reply shapes of the copy trading routes: settings, traders and follows, plus the filters lists
// take. It also holds the trimmed trader snapshot kept in the audit trail, which leaves the public name out
// because it is personal data, and the functions that turn stored rows into these shapes.

package copytrading

import (
	"time"

	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// settingsRequest is the full set of copy trading rules a business saves as one new version.
type settingsRequest struct {
	EffectiveAt        *time.Time       `json:"effective_at"`
	PerformanceFeePct  *decimal.Decimal `json:"performance_fee_pct" binding:"required" swaggertype:"string"`
	TraderSharePct     *decimal.Decimal `json:"trader_share_pct" binding:"required" swaggertype:"string"`
	SubscriptionUSD    decimal.Decimal  `json:"subscription_usd" swaggertype:"string"`
	ManagementFeePct   decimal.Decimal  `json:"management_fee_pct" swaggertype:"string"`
	Settlement         string           `json:"settlement" binding:"required,oneof=per_trade weekly monthly"`
	TradersSetFee      *bool            `json:"traders_set_fee" binding:"required"`
	TraderFeeMaxPct    *decimal.Decimal `json:"trader_fee_max_pct" swaggertype:"string"`
	MinTier            int16            `json:"min_tier" binding:"min=0,max=9"`
	MinAccountAgeDays  int              `json:"min_account_age_days" binding:"min=0,max=36500"`
	MinEquityUSD       decimal.Decimal  `json:"min_equity_usd" swaggertype:"string"`
	MinVolume30dUSD    decimal.Decimal  `json:"min_volume_30d_usd" swaggertype:"string"`
	PauseDrawdownPct   *decimal.Decimal `json:"pause_drawdown_pct" swaggertype:"string"`
	Approval           string           `json:"approval" binding:"required,oneof=auto manual"`
	CopyPerps          *bool            `json:"copy_perps" binding:"required"`
	CopySpot           *bool            `json:"copy_spot" binding:"required"`
	CopyPredictions    *bool            `json:"copy_predictions" binding:"required"`
	ModeProportional   *bool            `json:"mode_proportional" binding:"required"`
	ModeRatio          *bool            `json:"mode_ratio" binding:"required"`
	ModeFixed          *bool            `json:"mode_fixed" binding:"required"`
	MinCopyUSD         decimal.Decimal  `json:"min_copy_usd" swaggertype:"string"`
	MaxAllocPct        *decimal.Decimal `json:"max_alloc_pct" swaggertype:"string"`
	MaxTraders         *int             `json:"max_traders" binding:"omitempty,min=1,max=100000"`
	MaxLeverage        *decimal.Decimal `json:"max_leverage" swaggertype:"string"`
	MaxSlippageBps     *int             `json:"max_slippage_bps" binding:"omitempty,min=0,max=10000"`
	StopLossPct        *decimal.Decimal `json:"stop_loss_pct" swaggertype:"string"`
	TraderCapacityUSD  *decimal.Decimal `json:"trader_capacity_usd" swaggertype:"string"`
	FailureHandling    *string          `json:"failure_handling" binding:"omitempty,oneof=skip retry" enums:"skip,retry"`
	RetryWindowSeconds *int             `json:"retry_window_seconds" binding:"omitempty,min=1,max=3600"`
}

// settingsResponse is one saved version of an app's copy trading rules.
type settingsResponse struct {
	Version            int              `json:"version"`
	EffectiveAt        time.Time        `json:"effective_at"`
	ChangedBy          *uuid.UUID       `json:"changed_by"`
	ChangedByActor     *string          `json:"changed_by_actor"`
	PerformanceFeePct  decimal.Decimal  `json:"performance_fee_pct" swaggertype:"string"`
	TraderSharePct     decimal.Decimal  `json:"trader_share_pct" swaggertype:"string"`
	SubscriptionUSD    decimal.Decimal  `json:"subscription_usd" swaggertype:"string"`
	ManagementFeePct   decimal.Decimal  `json:"management_fee_pct" swaggertype:"string"`
	Settlement         string           `json:"settlement"`
	TradersSetFee      bool             `json:"traders_set_fee"`
	TraderFeeMaxPct    *decimal.Decimal `json:"trader_fee_max_pct" swaggertype:"string"`
	MinTier            int16            `json:"min_tier"`
	MinAccountAgeDays  int              `json:"min_account_age_days"`
	MinEquityUSD       decimal.Decimal  `json:"min_equity_usd" swaggertype:"string"`
	MinVolume30dUSD    decimal.Decimal  `json:"min_volume_30d_usd" swaggertype:"string"`
	PauseDrawdownPct   *decimal.Decimal `json:"pause_drawdown_pct" swaggertype:"string"`
	Approval           string           `json:"approval"`
	CopyPerps          bool             `json:"copy_perps"`
	CopySpot           bool             `json:"copy_spot"`
	CopyPredictions    bool             `json:"copy_predictions"`
	ModeProportional   bool             `json:"mode_proportional"`
	ModeRatio          bool             `json:"mode_ratio"`
	ModeFixed          bool             `json:"mode_fixed"`
	MinCopyUSD         decimal.Decimal  `json:"min_copy_usd" swaggertype:"string"`
	MaxAllocPct        *decimal.Decimal `json:"max_alloc_pct" swaggertype:"string"`
	MaxTraders         *int             `json:"max_traders"`
	MaxLeverage        *decimal.Decimal `json:"max_leverage" swaggertype:"string"`
	MaxSlippageBps     *int             `json:"max_slippage_bps"`
	StopLossPct        *decimal.Decimal `json:"stop_loss_pct" swaggertype:"string"`
	TraderCapacityUSD  *decimal.Decimal `json:"trader_capacity_usd" swaggertype:"string"`
	FailureHandling    *string          `json:"failure_handling" enums:"skip,retry"`
	RetryWindowSeconds *int             `json:"retry_window_seconds"`
	CreatedAt          time.Time        `json:"created_at"`
}

// traderRegisterRequest asks to make one of the app's customers a trader that others can copy.
type traderRegisterRequest struct {
	CustomerID        uuid.UUID        `json:"customer_id" binding:"required"`
	PublicName        string           `json:"public_name" binding:"required"`
	PerformanceFeePct *decimal.Decimal `json:"performance_fee_pct" swaggertype:"string"`
}

// traderUpdateRequest changes a trader's public name, their own fee, or both.
type traderUpdateRequest struct {
	PublicName        *string          `json:"public_name"`
	PerformanceFeePct *decimal.Decimal `json:"performance_fee_pct" swaggertype:"string"`
}

// reasonRequest carries the short code saying why something was paused or stopped.
type reasonRequest struct {
	ReasonCode string `json:"reason_code" binding:"required"`
}

// traderResponse is a trader as shown to the business and to staff.
type traderResponse struct {
	ID                uuid.UUID        `json:"id"`
	CustomerID        uuid.UUID        `json:"customer_id"`
	PublicName        *string          `json:"public_name"`
	Status            string           `json:"status"`
	PerformanceFeePct *decimal.Decimal `json:"performance_fee_pct" swaggertype:"string"`
	ListedAt          *time.Time       `json:"listed_at"`
	PausedAt          *time.Time       `json:"paused_at"`
	PauseReasonCode   *string          `json:"pause_reason_code"`
	EquityUSD         *decimal.Decimal `json:"equity_usd" swaggertype:"string"`
	Return30dPct      *decimal.Decimal `json:"return_30d_pct" swaggertype:"string"`
	DrawdownPct       *decimal.Decimal `json:"drawdown_pct" swaggertype:"string"`
	Volume30dUSD      *decimal.Decimal `json:"volume_30d_usd" swaggertype:"string"`
	Products          []string         `json:"products"`
	FeesEarnedUSD     decimal.Decimal  `json:"fees_earned_usd" swaggertype:"string"`
	StatsAt           *time.Time       `json:"stats_at"`
	CreatedAt         time.Time        `json:"created_at"`
	UpdatedAt         time.Time        `json:"updated_at"`
}

// traderSnapshot is what the audit trail keeps about a trader; the public name is left out because it is personal data.
type traderSnapshot struct {
	ID                uuid.UUID        `json:"id"`
	CustomerID        uuid.UUID        `json:"customer_id"`
	Status            string           `json:"status"`
	PerformanceFeePct *decimal.Decimal `json:"performance_fee_pct"`
	ListedAt          *time.Time       `json:"listed_at"`
	PausedAt          *time.Time       `json:"paused_at"`
	PauseReasonCode   *string          `json:"pause_reason_code"`
	NameChanged       bool             `json:"public_name_changed,omitempty"`
	FollowsStopped    int              `json:"follows_stopped,omitempty"`
}

// followRequest asks to start copying a trader with the copier's chosen size and limits.
type followRequest struct {
	CopierCustomerID         uuid.UUID        `json:"copier_customer_id" binding:"required"`
	CopyTraderID             uuid.UUID        `json:"copy_trader_id" binding:"required"`
	Mode                     string           `json:"mode" binding:"required,oneof=proportional ratio fixed"`
	AmountUSD                *decimal.Decimal `json:"amount_usd" swaggertype:"string"`
	Ratio                    *decimal.Decimal `json:"ratio" swaggertype:"string"`
	MaxLeverage              *decimal.Decimal `json:"max_leverage" swaggertype:"string"`
	MaxSlippageBps           *int             `json:"max_slippage_bps" binding:"omitempty,min=0,max=10000"`
	StopLossPct              *decimal.Decimal `json:"stop_loss_pct" swaggertype:"string"`
	TermsVersion             string           `json:"terms_version" binding:"required,max=64"`
	RiskDisclosureAcceptedAt *time.Time       `json:"risk_disclosure_accepted_at" binding:"required"`
}

// followResponse is one copier following one trader, with the limits it runs under.
type followResponse struct {
	ID                       uuid.UUID        `json:"id"`
	CopierCustomerID         uuid.UUID        `json:"copier_customer_id"`
	CopyTraderID             uuid.UUID        `json:"copy_trader_id"`
	SettingsVersion          int              `json:"settings_version"`
	Mode                     string           `json:"mode"`
	AmountUSD                *decimal.Decimal `json:"amount_usd" swaggertype:"string"`
	Ratio                    *decimal.Decimal `json:"ratio" swaggertype:"string"`
	MaxLeverage              *decimal.Decimal `json:"max_leverage" swaggertype:"string"`
	MaxSlippageBps           *int             `json:"max_slippage_bps"`
	StopLossPct              *decimal.Decimal `json:"stop_loss_pct" swaggertype:"string"`
	HighWaterMarkUSD         decimal.Decimal  `json:"high_water_mark_usd" swaggertype:"string"`
	TermsVersion             string           `json:"terms_version"`
	RiskDisclosureAcceptedAt time.Time        `json:"risk_disclosure_accepted_at"`
	Status                   string           `json:"status"`
	StartedAt                time.Time        `json:"started_at"`
	StoppedAt                *time.Time       `json:"stopped_at"`
	StopReasonCode           *string          `json:"stop_reason_code"`
	CopiedFills              int              `json:"copied_fills"`
	CopiedVolumeUSD          decimal.Decimal  `json:"copied_volume_usd" swaggertype:"string"`
	RealizedPnlUSD           decimal.Decimal  `json:"realized_pnl_usd" swaggertype:"string"`
	ReturnPct                *decimal.Decimal `json:"return_pct" swaggertype:"string"`
	DrawdownPct              decimal.Decimal  `json:"drawdown_pct" swaggertype:"string"`
	MaxDrawdownPct           decimal.Decimal  `json:"max_drawdown_pct" swaggertype:"string"`
	FeesAccruedUSD           decimal.Decimal  `json:"fees_accrued_usd" swaggertype:"string"`
	FeesSettledUSD           decimal.Decimal  `json:"fees_settled_usd" swaggertype:"string"`
	CreatedAt                time.Time        `json:"created_at"`
	UpdatedAt                time.Time        `json:"updated_at"`
}

// traderFilter narrows a list of traders to one status when it is set.
type traderFilter struct {
	Status string
}

// followFilter narrows a list of follows by trader, copier and status when they are set.
type followFilter struct {
	TraderID uuid.UUID
	CopierID uuid.UUID
	Status   string
}

// toSettingsResponse turns a stored settings version into its reply shape.
func toSettingsResponse(s model.CopySettings) settingsResponse {
	return settingsResponse{
		Version:            s.Version,
		EffectiveAt:        s.EffectiveAt,
		ChangedBy:          s.ChangedBy,
		ChangedByActor:     s.ChangedByActor,
		PerformanceFeePct:  s.PerformanceFeePct,
		TraderSharePct:     s.TraderSharePct,
		SubscriptionUSD:    s.SubscriptionUSD,
		ManagementFeePct:   s.ManagementFeePct,
		Settlement:         s.Settlement,
		TradersSetFee:      s.TradersSetFee,
		TraderFeeMaxPct:    s.TraderFeeMaxPct,
		MinTier:            s.MinTier,
		MinAccountAgeDays:  s.MinAccountAgeDays,
		MinEquityUSD:       s.MinEquityUSD,
		MinVolume30dUSD:    s.MinVolume30dUSD,
		PauseDrawdownPct:   s.PauseDrawdownPct,
		Approval:           s.Approval,
		CopyPerps:          s.CopyPerps,
		CopySpot:           s.CopySpot,
		CopyPredictions:    s.CopyPredictions,
		ModeProportional:   s.ModeProportional,
		ModeRatio:          s.ModeRatio,
		ModeFixed:          s.ModeFixed,
		MinCopyUSD:         s.MinCopyUSD,
		MaxAllocPct:        s.MaxAllocPct,
		MaxTraders:         s.MaxTraders,
		MaxLeverage:        s.MaxLeverage,
		MaxSlippageBps:     s.MaxSlippageBps,
		StopLossPct:        s.StopLossPct,
		TraderCapacityUSD:  s.TraderCapacityUSD,
		FailureHandling:    s.FailureHandling,
		RetryWindowSeconds: s.RetryWindowSeconds,
		CreatedAt:          s.CreatedAt,
	}
}

// toTraderResponse turns a stored trader into its reply shape.
func toTraderResponse(t model.CopyTrader) traderResponse {
	return traderResponse{
		ID:                t.ID,
		CustomerID:        t.CustomerID,
		PublicName:        t.PublicName,
		Status:            t.Status,
		PerformanceFeePct: t.PerformanceFeePct,
		ListedAt:          t.ListedAt,
		PausedAt:          t.PausedAt,
		PauseReasonCode:   t.PauseReasonCode,
		EquityUSD:         t.EquityUSD,
		Return30dPct:      t.Return30dPct,
		DrawdownPct:       t.DrawdownPct,
		Volume30dUSD:      t.Volume30dUSD,
		Products:          append([]string{}, t.Products...),
		FeesEarnedUSD:     t.FeesEarnedUSD,
		StatsAt:           t.StatsAt,
		CreatedAt:         t.CreatedAt,
		UpdatedAt:         t.UpdatedAt,
	}
}

// toTraderSnapshot turns a stored trader into the form kept in the audit trail.
func toTraderSnapshot(t model.CopyTrader) traderSnapshot {
	return traderSnapshot{
		ID:                t.ID,
		CustomerID:        t.CustomerID,
		Status:            t.Status,
		PerformanceFeePct: t.PerformanceFeePct,
		ListedAt:          t.ListedAt,
		PausedAt:          t.PausedAt,
		PauseReasonCode:   t.PauseReasonCode,
	}
}

// toFollowResponse turns a stored follow into its reply shape.
func toFollowResponse(f model.CopyFollow) followResponse {
	return followResponse{
		ID:                       f.ID,
		CopierCustomerID:         f.CopierCustomerID,
		CopyTraderID:             f.CopyTraderID,
		SettingsVersion:          f.SettingsVersion,
		Mode:                     f.Mode,
		AmountUSD:                f.AmountUSD,
		Ratio:                    f.Ratio,
		MaxLeverage:              f.MaxLeverage,
		MaxSlippageBps:           f.MaxSlippageBps,
		StopLossPct:              f.StopLossPct,
		HighWaterMarkUSD:         f.HighWaterMarkUSD,
		TermsVersion:             f.TermsVersion,
		RiskDisclosureAcceptedAt: f.RiskDisclosureAcceptedAt,
		Status:                   f.Status,
		StartedAt:                f.StartedAt,
		StoppedAt:                f.StoppedAt,
		StopReasonCode:           f.StopReasonCode,
		CopiedFills:              f.CopiedFills,
		CopiedVolumeUSD:          f.CopiedVolumeUSD,
		RealizedPnlUSD:           f.RealizedPnlUSD,
		ReturnPct:                followReturn(f),
		DrawdownPct:              f.DrawdownPct,
		MaxDrawdownPct:           f.MaxDrawdownPct,
		FeesAccruedUSD:           f.FeesAccruedUSD,
		FeesSettledUSD:           f.FeesSettledUSD,
		CreatedAt:                f.CreatedAt,
		UpdatedAt:                f.UpdatedAt,
	}
}

// SampleEvents returns a realistic payload for each copy trading webhook this service sends, built the way the real ones are, for console test sends.
func SampleEvents(uuid.UUID) map[string]any {
	now := time.Now().UTC()
	amount, leverage, slippage := decimal.NewFromInt(500), decimal.NewFromInt(5), 50
	started := model.CopyFollow{
		ID: uuid.New(), CopierCustomerID: uuid.New(), CopyTraderID: uuid.New(), SettingsVersion: 1, Mode: modeFixed,
		AmountUSD: &amount, MaxLeverage: &leverage, MaxSlippageBps: &slippage, HighWaterMarkUSD: amount,
		TermsVersion: "2026-12-01", RiskDisclosureAcceptedAt: now, Status: followActive, StartedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	stopped := started
	reason := "copier_stopped"
	stopped.Status, stopped.StoppedAt, stopped.StopReasonCode = followStopped, &now, &reason
	name, fee := "alpha_desk", decimal.NewFromInt(10)
	trader := model.CopyTrader{
		ID: started.CopyTraderID, CustomerID: uuid.New(), PublicName: &name, Status: traderListed, PerformanceFeePct: &fee,
		ListedAt: &now, Products: []string{"perps"}, CreatedAt: now, UpdatedAt: now,
	}
	price, size := decimal.NewFromInt(3000), decimal.RequireFromString("0.05")
	placed := model.CopyOrder{
		ID: uuid.New(), FollowID: started.ID, LeaderFillRef: "hl:fill:123456789:0x0000000000000000000000000000000000000001", Leg: 0,
		Action: actionOpen, Venue: "hyperliquid", Symbol: "ETH", Side: sideBuy, Size: size, LimitPrice: price,
		Status: orderFilled, Attempt: 1, FilledSize: size, FilledPrice: &price, LeaderFilledAt: now, FilledAt: &now, CreatedAt: now, UpdatedAt: now,
	}
	skipped := placed
	skipReason := reasonBelowLot
	skipped.ID, skipped.Status, skipped.ReasonCode, skipped.Attempt = uuid.New(), orderSkipped, &skipReason, 0
	skipped.FilledSize, skipped.FilledPrice, skipped.FilledAt = decimal.Zero, nil, nil
	return map[string]any{
		topicTraderListed:  toTraderResponse(trader),
		topicFollowStarted: toFollowResponse(started),
		topicFollowStopped: toFollowResponse(stopped),
		topicOrderPlaced:   toOrderResponse(placed),
		topicOrderSkipped:  toOrderResponse(skipped),
	}
}

// orderFilter narrows a list of copy order legs to one follow and one status when they are set.
type orderFilter struct {
	FollowID uuid.UUID
	Status   string
}

// orderResponse is one leg of a leader fill the engine copied, or decided not to, for one follow.
type orderResponse struct {
	ID             uuid.UUID        `json:"id"`
	FollowID       uuid.UUID        `json:"follow_id"`
	LeaderFillRef  string           `json:"leader_fill_ref"`
	Leg            int16            `json:"leg"`
	Action         string           `json:"action" enums:"open,increase,reduce,close"`
	Venue          string           `json:"venue"`
	Symbol         string           `json:"symbol"`
	Side           string           `json:"side" enums:"buy,sell"`
	Size           decimal.Decimal  `json:"size" swaggertype:"string"`
	LimitPrice     decimal.Decimal  `json:"limit_price" swaggertype:"string"`
	ReduceOnly     bool             `json:"reduce_only"`
	Status         string           `json:"status" enums:"pending,filled,skipped,unknown"`
	ReasonCode     *string          `json:"reason_code"`
	Attempt        int              `json:"attempt"`
	FilledSize     decimal.Decimal  `json:"filled_size" swaggertype:"string"`
	FilledPrice    *decimal.Decimal `json:"filled_price" swaggertype:"string"`
	RealizedPnlUSD decimal.Decimal  `json:"realized_pnl_usd" swaggertype:"string"`
	LeaderFilledAt time.Time        `json:"leader_filled_at"`
	FilledAt       *time.Time       `json:"filled_at"`
	CreatedAt      time.Time        `json:"created_at"`
	UpdatedAt      time.Time        `json:"updated_at"`
}

// statsResponse is the app's copy trading totals: what was copied in the last 30 days and the fees charged so far.
type statsResponse struct {
	EngineOn           bool            `json:"engine_on"`
	CopiedVolume30dUSD decimal.Decimal `json:"copied_volume_30d_usd" swaggertype:"string"`
	CopiedFills30d     int             `json:"copied_fills_30d"`
	Skipped30d         int             `json:"skipped_30d"`
	Unknown30d         int             `json:"unknown_30d"`
	FeesAccruedUSD     decimal.Decimal `json:"fees_accrued_usd" swaggertype:"string"`
	FeesSettledUSD     decimal.Decimal `json:"fees_settled_usd" swaggertype:"string"`
	FeesUnfundedUSD    decimal.Decimal `json:"fees_unfunded_usd" swaggertype:"string"`
}

// traderOrderTotal is what the engine copied from one trader in the last 30 days.
type traderOrderTotal struct {
	TraderID           uuid.UUID       `bun:"copy_trader_id"`
	CopiedVolume30dUSD decimal.Decimal `bun:"copied_volume_30d_usd"`
	CopiedFills30d     int             `bun:"copied_fills_30d"`
	Skipped30d         int             `bun:"skipped_30d"`
	Unknown30d         int             `bun:"unknown_30d"`
}

// traderFollowTotal is how many live follows copy one trader and the dollar amounts they copy with.
type traderFollowTotal struct {
	TraderID        uuid.UUID       `bun:"copy_trader_id"`
	Copiers         int             `bun:"copiers"`
	CopiedAmountUSD decimal.Decimal `bun:"copied_amount_usd"`
}

// traderStatsResponse is one trader's copy trading figures, the same ones the console's trader table shows.
type traderStatsResponse struct {
	TraderID           uuid.UUID        `json:"trader_id"`
	CustomerID         uuid.UUID        `json:"customer_id"`
	PublicName         *string          `json:"public_name"`
	Status             string           `json:"status"`
	Copiers            int              `json:"copiers"`
	CopiedAmountUSD    decimal.Decimal  `json:"copied_amount_usd" swaggertype:"string"`
	CopiedVolume30dUSD decimal.Decimal  `json:"copied_volume_30d_usd" swaggertype:"string"`
	CopiedFills30d     int              `json:"copied_fills_30d"`
	Skipped30d         int              `json:"skipped_30d"`
	Unknown30d         int              `json:"unknown_30d"`
	Return30dPct       *decimal.Decimal `json:"return_30d_pct" swaggertype:"string"`
	DrawdownPct        *decimal.Decimal `json:"drawdown_pct" swaggertype:"string"`
	FeesEarnedUSD      decimal.Decimal  `json:"fees_earned_usd" swaggertype:"string"`
	StatsAt            *time.Time       `json:"stats_at"`
}

// toTraderStatsResponse puts a trader's own figures next to what was copied from them.
func toTraderStatsResponse(t model.CopyTrader, follows traderFollowTotal, orders traderOrderTotal) traderStatsResponse {
	return traderStatsResponse{
		TraderID:           t.ID,
		CustomerID:         t.CustomerID,
		PublicName:         t.PublicName,
		Status:             t.Status,
		Copiers:            follows.Copiers,
		CopiedAmountUSD:    follows.CopiedAmountUSD,
		CopiedVolume30dUSD: orders.CopiedVolume30dUSD.Round(2),
		CopiedFills30d:     orders.CopiedFills30d,
		Skipped30d:         orders.Skipped30d,
		Unknown30d:         orders.Unknown30d,
		Return30dPct:       t.Return30dPct,
		DrawdownPct:        t.DrawdownPct,
		FeesEarnedUSD:      t.FeesEarnedUSD,
		StatsAt:            t.StatsAt,
	}
}

// toOrderResponse turns a stored copy order leg into its reply shape.
func toOrderResponse(o model.CopyOrder) orderResponse {
	return orderResponse{
		ID:             o.ID,
		FollowID:       o.FollowID,
		LeaderFillRef:  o.LeaderFillRef,
		Leg:            o.Leg,
		Action:         o.Action,
		Venue:          o.Venue,
		Symbol:         o.Symbol,
		Side:           o.Side,
		Size:           o.Size,
		LimitPrice:     o.LimitPrice,
		ReduceOnly:     o.ReduceOnly,
		Status:         o.Status,
		ReasonCode:     o.ReasonCode,
		Attempt:        o.Attempt,
		FilledSize:     o.FilledSize,
		FilledPrice:    o.FilledPrice,
		RealizedPnlUSD: o.RealizedPnlUSD,
		LeaderFilledAt: o.LeaderFilledAt,
		FilledAt:       o.FilledAt,
		CreatedAt:      o.CreatedAt,
		UpdatedAt:      o.UpdatedAt,
	}
}

// followReturn is a follow's realised result as a share of its amount, or nothing in ratio mode, which has no amount.
func followReturn(f model.CopyFollow) *decimal.Decimal {
	if f.AmountUSD == nil || !f.AmountUSD.IsPositive() {
		return nil
	}
	r := f.RealizedPnlUSD.Div(*f.AmountUSD).Mul(decimal.NewFromInt(hundred)).Round(2)
	return &r
}
