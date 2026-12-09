// How one leader fill becomes copy order legs. A fill is split into the part that shrinks the leader's position and
// the part that opens or grows one, using the position the venue says the leader had before it. A shrinking part is
// copied as the same share of the follow's own copied position; an opening part is sized by the follow's mode and
// then cut to the follow's allocation, its leverage and the trader's capacity, rounded down to the market's lot.

package copytrading

import (
	"strings"

	"github.com/shopspring/decimal"
)

// These are the ways a copied leg changes the follow's position.
const (
	actionOpen     = "open"
	actionIncrease = "increase"
	actionReduce   = "reduce"
	actionClose    = "close"
)

// These are the order sides the wallet's fill feed and routing use.
const (
	sideBuy  = "buy"
	sideSell = "sell"
)

// These are the legs of one leader fill: the part that shrinks the leader's position and the part that opens or grows one.
const (
	legShrink int16 = 0
	legGrow   int16 = 1
)

// bpsPerUnit is how many basis points make a whole.
const bpsPerUnit = 10_000

// maxSignificantFigures is the most significant figures a Hyperliquid price may carry.
const maxSignificantFigures = 5

// leaderLeg is one part of a leader fill: what it does to the leader's position, its side and its size.
type leaderLeg struct {
	leg    int16
	action string
	side   string
	size   decimal.Decimal
	before decimal.Decimal
}

// splitFill turns a leader fill into its shrinking and growing parts, or reports false when the fill does not say the position before it.
func splitFill(side string, size decimal.Decimal, start *decimal.Decimal) ([]leaderLeg, bool) {
	if start == nil || (side != sideBuy && side != sideSell) || !size.IsPositive() {
		return nil, false
	}
	delta := size
	if side == sideSell {
		delta = size.Neg()
	}
	before := *start
	if before.IsZero() || before.Sign() == delta.Sign() {
		action := actionIncrease
		if before.IsZero() {
			action = actionOpen
		}
		return []leaderLeg{{leg: legGrow, action: action, side: side, size: size, before: before.Abs()}}, true
	}
	held := before.Abs()
	shrink := decimal.Min(size, held)
	action := actionReduce
	if shrink.Equal(held) {
		action = actionClose
	}
	legs := []leaderLeg{{leg: legShrink, action: action, side: side, size: shrink, before: held}}
	if rest := size.Sub(shrink); rest.IsPositive() {
		legs = append(legs, leaderLeg{leg: legGrow, action: actionOpen, side: side, size: rest})
	}
	return legs, true
}

// productOfFill names the product a fill belongs to: Hyperliquid spot pairs carry a slash or an at sign, everything else is perps.
func productOfFill(venue, symbol string) string {
	if venue == venueHyperliquid && strings.ContainsAny(symbol, "/@") {
		return productSpot
	}
	return productPerps
}

// openSize is the size an opening leg asks for in the follow's mode: the leader's size scaled to the allocation, times the ratio, or the fixed USD amount at the price.
func openSize(mode string, leader, price decimal.Decimal, amount, ratio *decimal.Decimal, leaderEquity decimal.Decimal) (decimal.Decimal, bool) {
	switch mode {
	case modeProportional:
		if amount == nil || !leaderEquity.IsPositive() {
			return decimal.Zero, false
		}
		return leader.Mul(*amount).Div(leaderEquity), true
	case modeRatio:
		if ratio == nil {
			return decimal.Zero, false
		}
		return leader.Mul(*ratio), true
	case modeFixed:
		if amount == nil || !price.IsPositive() {
			return decimal.Zero, false
		}
		return amount.Div(price), true
	}
	return decimal.Zero, false
}

// shrinkSize is the share of the follow's own position that matches the share of the leader's position a shrinking leg takes; closing takes all of it.
func shrinkSize(l leaderLeg, held decimal.Decimal) decimal.Decimal {
	if l.action == actionClose || !l.before.IsPositive() {
		return held
	}
	return held.Mul(l.size).Div(l.before)
}

// roomFor cuts a size so that its value at the price fits in the USD room left, never below zero.
func roomFor(size, price, room decimal.Decimal) decimal.Decimal {
	if !room.IsPositive() || !price.IsPositive() {
		return decimal.Zero
	}
	return decimal.Min(size, room.Div(price))
}

// floorToStep rounds a size down to a whole number of steps; a missing step leaves it unchanged.
func floorToStep(v, step decimal.Decimal) decimal.Decimal {
	if !step.IsPositive() {
		return v
	}
	return v.Div(step).Floor().Mul(step)
}

// bandPrice is the worst price a copy may fill at: the leader's price moved against the copier by the slippage band, rounded towards the leader's price to the market's tick and five significant figures.
func bandPrice(price decimal.Decimal, side string, bps int, tick decimal.Decimal) decimal.Decimal {
	move := price.Mul(decimal.NewFromInt(int64(bps))).Div(decimal.NewFromInt(bpsPerUnit))
	if side == sideBuy {
		return roundPrice(price.Add(move), tick, false)
	}
	return roundPrice(price.Sub(move), tick, true)
}

// roundPrice rounds a price to the tick and to five significant figures, upwards or downwards as asked.
func roundPrice(px, tick decimal.Decimal, up bool) decimal.Decimal {
	if !px.IsPositive() {
		return px
	}
	figures := decimal.New(1, int32(px.NumDigits()+int(px.Exponent())-maxSignificantFigures))
	step := decimal.Max(tick, figures)
	units := px.Div(step)
	if up {
		return units.Ceil().Mul(step)
	}
	return units.Floor().Mul(step)
}

// positionAfter applies a signed fill to a signed position and returns the result realised, the new size and the new entry price.
func positionAfter(size, entry, delta, px decimal.Decimal) (decimal.Decimal, decimal.Decimal, decimal.Decimal) {
	if size.IsZero() || size.Sign() == delta.Sign() {
		held, added := size.Abs(), delta.Abs()
		return decimal.Zero, size.Add(delta), held.Mul(entry).Add(added.Mul(px)).Div(held.Add(added))
	}
	closing := decimal.Min(delta.Abs(), size.Abs())
	direction := decimal.NewFromInt(int64(size.Sign()))
	pnl := closing.Mul(px.Sub(entry)).Mul(direction)
	after := size.Add(delta)
	if !after.IsZero() && after.Sign() != size.Sign() {
		entry = px
	}
	return pnl, after, entry
}
