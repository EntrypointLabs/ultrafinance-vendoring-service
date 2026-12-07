// Package webhook delivers the events every service queues in the shared outbox table: business events go
// to the app's subscribed webhook endpoints, a new payout destination is emailed to the organization's
// owners, a change to an app's trusted networks, websites or trading fee is emailed to its owners, and an
// endpoint turned off for failing is emailed to its owners and admins.
//
// # How it works
//
// A Dispatcher runs on every replica. Each pass claims a batch of due outbox rows with
// SELECT ... FOR UPDATE SKIP LOCKED and stamps them with a lease, so no two replicas hold the same row. Only
// the topics this package knows are claimed. A row older than an hour whose topic is neither one of these nor
// listed in Config.KeepTopics has no reader in either service, so it is marked done with last_error
// "no consumer" instead of piling up. A service that starts reading a new topic must list it there.
//
// For a webhook event, every active endpoint of the app whose events list holds the topic (or "*") gets one
// signed POST per attempt. Each attempt is a webhook_delivery row; an endpoint that already answered 2xx for
// the event is skipped, so a retry only goes to the endpoints that failed. The request carries:
//
//   - UltraFinance-Event-Id: the outbox row id, the same on every attempt, for the receiver to drop repeats.
//   - UltraFinance-Event-Type: the topic.
//   - UltraFinance-Signature: "t=<unix seconds>,v1=<hex>", where v1 is HMAC-SHA256 with the endpoint's
//     signing secret over "<t>.<body>". During a secret rotation a second v1 is added for the old secret.
//
// The body is {"id", "type", "created_at", "data"}. Requests go only to public addresses: the dialer refuses
// private, loopback, link-local and other internal addresses, including IPv4 hidden in NAT64 or 6to4,
// even when a public name resolves to one.
//
// A test ping or a resend queued from the console names one endpoint that is not deleted, active or
// disabled, and gets exactly one attempt whatever the endpoint answers. A test ping is sent as a test.ping
// event whose id is the row's own; a resend sends the earlier event again under its original id. An attempt
// already recorded since the row was queued means the row was replayed, so nothing is sent twice.
//
// A row is finished only by the replica still holding its lease. When every endpoint or owner has been
// reached it is marked done; otherwise it is offered again after a growing wait, and given up after
// Config.MaxAttempts with the last error kept on the row. Delivery is at least once.
//
// An endpoint that fails Config.DisableAfter deliveries in a row is turned off. The update only matches an
// active endpoint, so exactly one replica turns it off; that replica queues one webhook_endpoint.disabled
// row in the same transaction, and the dispatcher emails each owner and admin once from it.
package webhook
