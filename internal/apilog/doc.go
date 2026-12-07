// Package apilog keeps a log of every request a business's API keys send and serves it to the console as the
// Logs and Analytics pages.
//
// # How it works
//
// A Recorder hooks onto the /v1 group. After each request it reads the app and key the sign-in check found and
// hands one row to a buffered channel without waiting. A background loop writes the rows in batches. When the
// buffer is full the row is dropped and a warning logged, so logging never slows or breaks a request.
//
// Writes are safe to repeat: the request id is unique per app and inserts skip a row that already exists.
//
// The console lists one page of an app's requests at a time, newest first, filtered by status class and path
// prefix, and reads daily totals of requests, errors and median time taken for the last 7, 30 or 90 days.
//
// Rows are kept for API_LOG_RETENTION (30 days by default). A Pruner runs on every replica, but only the one
// holding a Postgres advisory lock deletes: every hour it removes the rows older than that, API_LOG_DELETE_BATCH
// (5000) of the oldest at a time with a short pause in between, so no delete holds locks for long. The daily
// totals are worked out from these rows and there is no separate rollup, so Analytics only covers the
// retention window: with the default 30 days, the days of a 90 day range older than that show zero.
package apilog
