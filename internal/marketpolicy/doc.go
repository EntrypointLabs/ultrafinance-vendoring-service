// Package marketpolicy tells businesses about new markets and, when they ask
// for it, lists those markets for their apps on their own.
//
// # How it works
//
// Each app keeps one policy per product (perps, spot, predictions) at
// GET and PUT /console/v1/organizations/{org_id}/apps/{app_id}/market-policy:
// a mode (notify, the default; auto_all; auto_threshold; off), an optional
// list of venues, auto-enable thresholds (24h volume, liquidity and, for
// perps, open interest) and a notify filter with the same thresholds. A
// figure the venue did not send never meets a threshold.
//
// The catalog sync writes one market_listed_event row per new market. The
// Worker, run on every replica, claims those rows with FOR UPDATE SKIP LOCKED
// and a lease, and for every app that has set the market's product up:
//
//   - skips it, saying why, when the product is off, the capability is not
//     active, the policy is off, the venue is not chosen, or the market does
//     not meet the policy;
//   - otherwise lists the market for the app through the same code as PUT on
//     an app market (so its rules, such as leverage limits, apply unchanged,
//     and a refusal is saved as the reason), with the venue's leverage limit,
//     lowered to the app's approved ceiling, as the app's cap;
//   - and tells the app with a market.listed webhook, unless the app has had
//     MARKET_POLICY_MAX_NOTIFY_PER_HOUR market webhooks in the past hour or
//     the event came in bulk (a venue's first sync, or a sync adding more
//     than MARKET_POLICY_BULK_THRESHOLD markets). Those notices wait for one
//     market.listed_digest webhook per app with the top MARKET_POLICY_DIGEST_TOP
//     markets by volume, then liquidity.
//
// Every outcome is one app_market_decision row per app, market and reason,
// written under a per-app lock, so retries and racing replicas act once.
// After each sync, markets first seen in the last MARKET_POLICY_WATCH_DAYS are
// checked again: one that now meets an app's auto threshold or notify filter
// is listed or announced once, with a market.trending webhook.
//
// A failing event is retried after a doubling wait and parked with its last
// error after MARKET_POLICY_MAX_ATTEMPTS; staff read parked events at
// GET /admin/v1/markets/listed-events?status=failed. Health is degraded while
// an event has waited longer than MARKET_POLICY_STALE_AFTER. Members read new
// markets with the app's decisions at GET .../apps/{app_id}/markets/new.
package marketpolicy
