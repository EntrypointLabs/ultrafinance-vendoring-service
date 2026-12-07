// Package marketsync keeps the market catalog in step with the routing
// service's live market lists, for every venue routing trades: Jupiter spot,
// Phoenix perps, World predictions and Hyperliquid perps and spot. The wallet
// signer only signs a trade on a market this catalog lists for that venue and
// product, so the catalog must follow what routing actually trades.
//
// # How it works
//
// Every MARKET_SYNC_INTERVAL one replica, the one holding the Postgres
// advisory lock, asks routing for each venue's list at once, each under
// MARKET_SYNC_TIMEOUT, then applies each venue in its own transaction:
//
//   - New markets are added with status_source sync and a market_listed_event
//     row, written once per market for notices and auto-enable rules. The
//     rows of a venue's first success, or of a run adding more than
//     BulkThreshold markets, are marked bulk; package marketpolicy consumes
//     them and its checks run after every sync through AfterSync.
//   - Seen markets get their last seen time and routing's figures (volume,
//     liquidity, open interest, listing time). A sync owned market also
//     follows routing's status (active is listed; reduce_only, paused and
//     unknown ones are reduce_only, as is a prediction past its closing time;
//     closed and resolved are delisted) and leverage limit (routing's highest
//     tier for perps, 1 for spot, none for predictions). When a limit falls,
//     every app cap above it is lowered to it, so app settings stay within
//     what PUT on an app market accepts, with an event on each app's trail.
//   - A sync owned market missing from MARKET_SYNC_DELIST_AFTER successful
//     lists in a row is delisted.
//   - A staff owned market (any staff POST or PATCH makes it so) only gets
//     its last seen time and figures; the sync never changes its status or
//     leverage and never relists it.
//
// A venue whose fetch fails, times out, answers other than 200, sends a list
// that cannot be read, lists nothing while it has open markets, or would
// delist more than MARKET_SYNC_MAX_DELIST_PCT of its open sync markets (at
// least one is always allowed) is rolled back untouched. Its failure is saved
// in market_sync_state and it is retried after a doubling wait of at most ten
// minutes; the other venues go on. Staff can run a sync now, and force one
// venue past the delist guard, through POST /admin/v1/markets/sync, and read
// every venue's state through GET. Health reports degraded once a venue has
// failed for longer than MARKET_SYNC_STALE_AFTER.
package marketsync
