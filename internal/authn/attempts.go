// Counts tries per subject, such as an email address, inside a time window, for limits whose answer the route
// writes itself instead of a 429. A limit of N is N slots in the attempt store, each held for the window once
// taken, so at most N tries fit in any window and a try can be given back; the ticket carries the slot and its
// claim token, so only the try that took a slot can free it. The store key is a hash of the limit's name and the
// subject, never the subject itself. Shared by every replica when the store is, which must hold claims for the window;
// in production it is the kit's Postgres key store with no claim lock.

package authn

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/middleware"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
)

// DefaultAttemptEntries is how many counted tries are remembered in memory when the guards are given no attempt store.
const DefaultAttemptEntries = 100_000

// AttemptLimit allows a fixed number of tries per subject inside a time window.
type AttemptLimit struct {
	store  middleware.IdempotencyStore
	name   string
	most   int
	window time.Duration
}

// AttemptLimit returns a limit of at most the given number of tries per subject per window, counted under its own name.
func (g *Guards) AttemptLimit(name string, most int, window time.Duration) AttemptLimit {
	return AttemptLimit{store: g.cfg.AttemptStore, name: name, most: most, window: window}
}

// Take uses up one try for the subject and returns a ticket that can give it back; it reports false when the window has none left.
func (l AttemptLimit) Take(ctx context.Context, subject string) (string, bool, error) {
	base := hex.EncodeToString(secret.Hash(l.name + "\x00" + subject))
	for slot := range l.most {
		key := base + ":" + strconv.Itoa(slot)
		claim, outcome, err := l.store.Claim(ctx, key, l.name, l.window)
		if err != nil {
			return "", false, fmt.Errorf("authn: count a %s try: %w", l.name, err)
		}
		if outcome == middleware.ClaimAcquired {
			return key + " " + claim.Token, true, nil
		}
	}
	return "", false, nil
}

// GiveBack frees the try behind a ticket so it no longer counts against its subject.
func (l AttemptLimit) GiveBack(ctx context.Context, ticket string) error {
	key, token, _ := strings.Cut(ticket, " ")
	if err := l.store.Release(ctx, key, token); err != nil {
		return fmt.Errorf("authn: give back a %s try: %w", l.name, err)
	}
	return nil
}
