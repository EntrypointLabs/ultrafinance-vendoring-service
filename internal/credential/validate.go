// Holds the checks on what callers send before it reaches the tables: the list of webhook event names, a
// webhook address that must be public https, allowed networks, website origins and app identifiers for
// keys, the daily spend limit, the rotation grace time, and which fields fit which kind of key. Lists are
// trimmed, repeats dropped and values put into the form the database stores.

package credential

import (
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the event names a webhook endpoint can subscribe to; EventAll means every event.
const (
	EventAll                    = "*"
	EventCustomerCreated        = "customer.created"
	EventCustomerUpdated        = "customer.updated"
	EventCustomerFrozen         = "customer.frozen"
	EventCustomerClosed         = "customer.closed"
	EventDepositCredited        = "deposit.credited"
	EventDepositUnattributed    = "deposit.unattributed"
	EventAllocationCompleted    = "allocation.completed"
	EventAllocationFailed       = "allocation.failed"
	EventDeallocationCompleted  = "deallocation.completed"
	EventDeallocationFailed     = "deallocation.failed"
	EventPayoutCompleted        = "payout.completed"
	EventPayoutFailed           = "payout.failed"
	EventPayoutApprovalAsked    = "payout.approval_requested"
	EventPayoutApproved         = "payout.approved"
	EventPayoutRejected         = "payout.rejected"
	EventCopyTraderListed       = "copy.trader.listed"
	EventCopyFollowStarted      = "copy.follow.started"
	EventCopyFollowStopped      = "copy.follow.stopped"
	EventCopyOrderPlaced        = "copy.order.placed"
	EventCopyOrderSkipped       = "copy.order.skipped"
	EventAppSigningPaused       = "app.signing_paused"
	EventAppSigningResumed      = "app.signing_resumed"
	EventAppAccessChanged       = "app.access_changed"
	EventAppTradingFeeChanged   = "app.trading_fee_changed"
	EventAppStatusChanged       = "app.status_changed"
	EventAppProductRestricted   = "app.product_restricted"
	EventAppProductRestored     = "app.product_restored"
	EventBusinessCheckChanged   = "organization.business_check_changed"
	EventReferralLinked         = "referral.linked"
	EventReferralFlagged        = "referral.flagged"
	EventReferralVoided         = "referral.voided"
	EventReferralRewardDue      = "referral.reward.due"
	EventReferralRewardPaid     = "referral.reward.paid"
	EventReferralRewardCancel   = "referral.reward.cancelled"
	EventReferralRewardUnfunded = "referral.reward.unfunded"
	EventMarketListed           = "market.listed"
	EventMarketTrending         = "market.trending"
	EventMarketListedDigest     = "market.listed_digest"
)

// These are the limits placed on what callers can send.
const (
	maxRotationGrace  = 7 * 24 * time.Hour
	maxBundleIDLength = 155
	maxSpendLimitExp  = 18
	maxAllowedMarkets = 200
	maxMarketNameLen  = 64
	spendLimitPlaces  = 2
	httpsDefaultPort  = "443"
	localhostName     = "localhost"
	minIPv4Bits       = 8
	minIPv6Bits       = 32
)

// keySpec is a checked and tidied request for a new API key.
type keySpec struct {
	kind      string
	mode      string
	label     string
	scopes    []string
	ips       []string
	origins   []string
	bundleIDs []string
	agentID   *uuid.UUID
	expiresAt *time.Time
}

// EventTypes lists every event name a webhook endpoint can subscribe to.
func EventTypes() []string {
	return []string{
		EventAll,
		EventCustomerCreated,
		EventCustomerUpdated,
		EventCustomerFrozen,
		EventCustomerClosed,
		EventDepositCredited,
		EventDepositUnattributed,
		EventAllocationCompleted,
		EventAllocationFailed,
		EventDeallocationCompleted,
		EventDeallocationFailed,
		EventPayoutCompleted,
		EventPayoutFailed,
		EventPayoutApprovalAsked,
		EventPayoutApproved,
		EventPayoutRejected,
		EventCopyTraderListed,
		EventCopyFollowStarted,
		EventCopyFollowStopped,
		EventCopyOrderPlaced,
		EventCopyOrderSkipped,
		EventAppSigningPaused,
		EventAppSigningResumed,
		EventAppAccessChanged,
		EventAppTradingFeeChanged,
		EventAppStatusChanged,
		EventAppProductRestricted,
		EventAppProductRestored,
		EventBusinessCheckChanged,
		EventReferralLinked,
		EventReferralFlagged,
		EventReferralVoided,
		EventReferralRewardDue,
		EventReferralRewardPaid,
		EventReferralRewardCancel,
		EventReferralRewardUnfunded,
		EventMarketListed,
		EventMarketTrending,
		EventMarketListedDigest,
	}
}

// invalid builds the error sent when a field breaks one of the rules.
func invalid(field, problem string) error {
	return httperror.Unprocessable(field + " " + problem)
}

// cleanText trims a required text field and rejects it when nothing is left.
func cleanText(field, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", invalid(field, "must not be blank")
	}
	return value, nil
}

// cleanList trims every item, runs the check on it and drops repeats while keeping the order.
func cleanList(field string, items []string, check func(string) (string, error)) ([]string, error) {
	out := make([]string, 0, len(items))
	for _, item := range items {
		value, err := check(strings.TrimSpace(item))
		if err != nil {
			return nil, invalid(field, "has a bad entry "+strconv.Quote(item)+": "+err.Error())
		}
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out, nil
}

// oneOf returns a check that accepts only the listed values.
func oneOf(allowed []string) func(string) (string, error) {
	return func(item string) (string, error) {
		if !slices.Contains(allowed, item) {
			return "", errors.New("allowed values are " + strings.Join(allowed, ", "))
		}
		return item, nil
	}
}

// notBlank is a check that accepts any text that is not empty.
func notBlank(item string) (string, error) {
	if item == "" {
		return "", errors.New("must not be blank")
	}
	return item, nil
}

// network is a check that accepts a network such as 203.0.113.0/24 and returns it in the form the database stores.
func network(item string) (string, error) {
	prefix, err := netip.ParsePrefix(item)
	if err != nil {
		return "", errors.New("must be a network in CIDR form such as 203.0.113.0/24")
	}
	return prefix.Masked().String(), nil
}

// origin returns a check that accepts https website origins, plus http://localhost for test keys.
func origin(mode string) func(string) (string, error) {
	return func(item string) (string, error) {
		u, err := url.Parse(item)
		if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return "", errors.New("must be an origin such as https://app.example.com with no path")
		}
		host := strings.ToLower(u.Hostname())
		secure := u.Scheme == "https" && !strings.Contains(host, "*")
		localTest := u.Scheme == "http" && host == localhostName && mode == ModeTest
		if !secure && !localTest {
			return "", errors.New("must be an https origin without wildcards; http://localhost is allowed on test keys only")
		}
		if u.Scheme == "https" && u.Port() == httpsDefaultPort {
			return u.Scheme + "://" + host, nil
		}
		return u.Scheme + "://" + strings.ToLower(u.Host), nil
	}
}

// CleanAppAccess checks an app's trusted networks and websites and returns them in stored form, nil for an empty
// list. Networks may not be wider than /8 (IPv4) or /32 (IPv6); websites are exact https origins, plus
// http://localhost, which only ever matches test keys because live keys cannot list it.
func CleanAppAccess(ips, origins []string) ([]string, []string, error) {
	cleanIPs, err := cleanList("allowed_ips", ips, trustedNetwork)
	if err != nil {
		return nil, nil, err
	}
	cleanOrigins, err := cleanList("allowed_origins", origins, origin(ModeTest))
	if err != nil {
		return nil, nil, err
	}
	return nilIfEmpty(cleanIPs), nilIfEmpty(cleanOrigins), nil
}

// trustedNetwork is a check like network that also refuses networks too wide to mean anything, such as 0.0.0.0/0.
func trustedNetwork(item string) (string, error) {
	value, err := network(item)
	if err != nil {
		return "", err
	}
	prefix := netip.MustParsePrefix(value)
	if (prefix.Addr().Is4() && prefix.Bits() < minIPv4Bits) || (prefix.Addr().Is6() && prefix.Bits() < minIPv6Bits) {
		return "", errors.New("is too wide; use /8 or narrower for IPv4 and /32 or narrower for IPv6")
	}
	return value, nil
}

// bundleID is a check that accepts a mobile app identifier such as com.example.app.
func bundleID(item string) (string, error) {
	bad := strings.IndexFunc(item, func(r rune) bool {
		return r > unicode.MaxASCII || (!unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-", r))
	})
	if item == "" || len(item) > maxBundleIDLength || bad != -1 {
		return "", errors.New("must be an app identifier such as com.example.app")
	}
	return item, nil
}

// checkSpendLimit makes sure a daily spend limit is not negative, has at most two decimals and fits the column.
func checkSpendLimit(limit *decimal.Decimal) error {
	if limit == nil {
		return nil
	}
	if limit.IsNegative() || !limit.Equal(limit.Round(spendLimitPlaces)) || limit.GreaterThanOrEqual(decimal.New(1, maxSpendLimitExp)) {
		return invalid("spend_limit_usd_day", "must be a non-negative amount with at most two decimals")
	}
	return nil
}

// checkOrderLimit makes sure a per-order limit is above zero, has at most two decimals and fits the column.
func checkOrderLimit(limit *decimal.Decimal) error {
	if limit == nil {
		return nil
	}
	if !limit.IsPositive() || !limit.Equal(limit.Round(spendLimitPlaces)) || limit.GreaterThanOrEqual(decimal.New(1, maxSpendLimitExp)) {
		return invalid("order_limit_usd", "must be an amount above zero with at most two decimals")
	}
	return nil
}

// checkMarkets trims a list of allowed markets and drops repeats; no list means every market and an empty one is refused.
func checkMarkets(markets *[]string) ([]string, error) {
	if markets == nil {
		return nil, nil
	}
	out, err := cleanList("allowed_markets", *markets, marketName)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 || len(out) > maxAllowedMarkets {
		return nil, invalid("allowed_markets", "must name between 1 and "+strconv.Itoa(maxAllowedMarkets)+" markets, or be null for every market")
	}
	return out, nil
}

// marketName is a check that accepts a market symbol of 1 to 64 characters.
func marketName(item string) (string, error) {
	if item == "" || utf8.RuneCountInString(item) > maxMarketNameLen {
		return "", errors.New("must be 1 to " + strconv.Itoa(maxMarketNameLen) + " characters")
	}
	return item, nil
}

// checkExpiry makes sure a new expiry time is still ahead and returns it as the database stores it; the time already stored is kept as it is.
func checkExpiry(expires, stored *time.Time) (*time.Time, error) {
	if expires == nil {
		return nil, nil
	}
	at := expires.UTC().Truncate(time.Microsecond)
	if stored != nil && stored.Equal(at) {
		return stored, nil
	}
	if !at.After(store.Now()) {
		return nil, invalid("expires_at", "must be in the future")
	}
	return &at, nil
}

// checkEvents makes sure every event name is known and collapses the list to "*" when it is present.
func checkEvents(events []string) ([]string, error) {
	out, err := cleanList("events", events, oneOf(EventTypes()))
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, invalid("events", "must name at least one event")
	}
	if slices.Contains(out, EventAll) {
		return []string{EventAll}, nil
	}
	return out, nil
}

// checkWebhookURL makes sure a webhook address is a public https URL and returns it in a tidy form.
func checkWebhookURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", invalid("url", "must be an https URL without credentials or fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		if !PublicAddress(addr) {
			return "", invalid("url", "must not point at a private, loopback, link-local or unspecified address")
		}
		return u.String(), nil
	}
	if !publicName(host) {
		return "", invalid("url", "must use a public host name")
	}
	return u.String(), nil
}

// PublicAddress reports whether an IP address is routable on the public internet. IPv4 addresses carried inside
// NAT64 (64:ff9b::/96) or 6to4 (2002::/16) addresses are unwrapped and checked as IPv4, since a gateway would
// deliver them to that IPv4 address.
func PublicAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if inner, ok := embeddedIPv4(addr); ok {
		addr = inner
	}
	if addr.Zone() != "" || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// blockedPrefixes lists the ranges that are not public even though the standard library's checks let them pass.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

// embeddedIPv4 returns the IPv4 address a NAT64 or 6to4 address carries, and whether it carries one.
func embeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	switch {
	case nat64.Contains(addr):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFour.Contains(addr):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

// These are the IPv6 ranges that carry an IPv4 address inside them.
var (
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// publicName reports whether a host name looks like a real internet name and not a local or numeric one.
func publicName(host string) bool {
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if len(labels) < 2 || slices.Contains(labels, "") || slices.Contains([]string{localhostName, "local", "internal"}, last) {
		return false
	}
	letters := strings.IndexFunc(last, func(r rune) bool { return !unicode.IsLetter(r) }) == -1
	return letters || strings.HasPrefix(last, "xn--")
}

// parseGrace reads how long a rotated key stays usable; nothing means it stops at once.
func parseGrace(raw *string) (time.Duration, error) {
	if raw == nil || *raw == "" {
		return 0, nil
	}
	grace, err := time.ParseDuration(*raw)
	if err != nil || grace < 0 || grace > maxRotationGrace {
		return 0, invalid("expire_old_in", "must be a duration such as 24h, at most "+maxRotationGrace.String())
	}
	return grace, nil
}

// newKeySpec checks a request for a new API key against every rule the table enforces.
func newKeySpec(req CreateAPIKeyRequest, now time.Time) (keySpec, error) {
	spec := keySpec{kind: req.Kind, mode: req.Mode, agentID: req.AgentID, expiresAt: req.ExpiresAt}
	var err error
	if spec.label, err = cleanText("label", req.Label); err != nil {
		return keySpec{}, err
	}
	if spec.ips, err = cleanList("allowed_ips", req.AllowedIPs, network); err != nil {
		return keySpec{}, err
	}
	if spec.origins, err = cleanList("allowed_origins", req.AllowedOrigins, origin(req.Mode)); err != nil {
		return keySpec{}, err
	}
	if spec.bundleIDs, err = cleanList("allowed_bundle_ids", req.AllowedBundleIDs, bundleID); err != nil {
		return keySpec{}, err
	}
	if spec.scopes, err = cleanList("scopes", req.Scopes, oneOf(scopesFor(req.Kind))); err != nil {
		return keySpec{}, err
	}
	if spec.expiresAt != nil && !spec.expiresAt.After(now) {
		return keySpec{}, invalid("expires_at", "must be in the future")
	}
	if err := spec.checkKind(); err != nil {
		return keySpec{}, err
	}
	spec.ips, spec.origins, spec.bundleIDs = nilIfEmpty(spec.ips), nilIfEmpty(spec.origins), nilIfEmpty(spec.bundleIDs)
	return spec, nil
}

// checkKind makes sure the fields that only fit some kinds of key are used with the right kind.
func (s keySpec) checkKind() error {
	publishable := s.kind == apikey.KindPublishable
	switch {
	case len(s.scopes) == 0:
		return invalid("scopes", "must name at least one scope")
	case publishable && len(s.ips) > 0:
		return invalid("allowed_ips", "cannot be set on a publishable key")
	case publishable && len(s.origins)+len(s.bundleIDs) == 0:
		return invalid("allowed_origins", "or allowed_bundle_ids must be set on a publishable key")
	case !publishable && len(s.origins)+len(s.bundleIDs) > 0:
		return invalid("allowed_origins", "and allowed_bundle_ids can only be set on a publishable key")
	case s.kind == apikey.KindAgent && s.agentID == nil:
		return invalid("agent_id", "is required for an agent key")
	case s.kind != apikey.KindAgent && s.agentID != nil:
		return invalid("agent_id", "can only be set on an agent key")
	}
	return nil
}

// scopesFor lists the scopes a kind of key may hold; publishable keys only get markets:read.
func scopesFor(kind string) []string {
	if kind == apikey.KindPublishable {
		return apikey.ReadScopes
	}
	return apikey.Scopes
}

// nilIfEmpty returns nil for an empty list so the database stores no list at all.
func nilIfEmpty(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	return items
}
