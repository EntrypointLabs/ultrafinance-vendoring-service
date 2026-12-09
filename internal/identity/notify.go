// Queues the account emails of this package in the transaction of the change they report: a sign-in from a browser or
// network the person has not used before, and a passkey or authenticator app added or removed. A sign-in is known when
// an earlier session carries the same device id or, without one, the same browser and system on the same network.
// The notice worker sends each row once.

package identity

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	kitemail "github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/notice"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the emails about sign-in methods, the names emails give methods and devices, how many earlier sessions a sign-in is compared with and the size of a home IPv6 network.
const (
	methodAdded         = kitemail.SignInMethodAdded
	methodRemoved       = kitemail.SignInMethodRemoved
	methodPasskey       = "Passkey"
	methodAuthenticator = "Authenticator app"
	unknownDevice       = "Unknown device"
	earlierSessions     = 200
	ipv6NetworkBits     = 64
)

// marker is a piece of text in a user agent and the browser or system it stands for.
type marker struct {
	text string
	name string
}

// These are the user agent markers of the browsers and systems emails name, most specific first.
var (
	browsers = []marker{{"Edg", "Edge"}, {"OPR/", "Opera"}, {"FxiOS/", "Firefox"}, {"Firefox/", "Firefox"}, {"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}}
	systems  = []marker{{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Windows", "Windows"}, {"Mac OS X", "macOS"}, {"Linux", "Linux"}}
)

// named returns the name of the first marker found in a user agent, or nothing.
func named(userAgent string, markers []marker) string {
	for _, m := range markers {
		if strings.Contains(userAgent, m.text) {
			return m.name
		}
	}
	return ""
}

// deviceName shortens a user agent to a browser and system such as "Chrome on macOS", or returns nothing when it names neither.
func deviceName(userAgent string) string {
	browser, system := named(userAgent, browsers), named(userAgent, systems)
	if browser != "" && system != "" {
		return browser + " on " + system
	}
	return browser + system
}

// network returns the part of an address that stays the same for one place: an IPv4 address itself, or the first 64 bits of an IPv6 one.
func network(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ip
	}
	if addr.Is4() || addr.Is4In6() {
		return addr.Unmap().String()
	}
	prefix, _ := addr.Prefix(ipv6NetworkBits)
	return prefix.String()
}

// text returns the string behind a pointer, or empty text when there is none.
func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// isNewDevice reports whether none of a person's earlier sessions came from this client; a first ever sign-in is not new.
func isNewDevice(earlier []model.ConsoleSession, client Client) bool {
	for _, session := range earlier {
		if client.DeviceID != "" && text(session.DeviceID) == client.DeviceID {
			return false
		}
		sameBrowser := deviceName(text(session.UserAgent)) == deviceName(client.UserAgent)
		sameNetwork := network(text(session.IP)) == network(client.IP)
		if client.DeviceID == "" && sameBrowser && sameNetwork {
			return false
		}
	}
	return len(earlier) > 0
}

// queueNewSignIn queues the new sign-in email for a session, once per session.
func queueNewSignIn(ctx context.Context, repo repository, session model.ConsoleSession, client Client, now time.Time) error {
	data := map[string]any{
		"Device": cmp.Or(deviceName(client.UserAgent), unknownDevice),
		"IP":     client.IP,
		"At":     kitemail.FormatTime(now.UTC()),
	}
	return notice.ToUser(ctx, repo.db, session.ConsoleUserID, kitemail.NewSignIn, session.ID.String(), data)
}

// queueMethodEmail queues the email telling a person that one of their sign-in methods was added or removed, once per method.
func queueMethodEmail(ctx context.Context, repo repository, user model.ConsoleUser, name string, methodID uuid.UUID, method, remaining string) error {
	data := map[string]any{
		"Email":     user.Email,
		"Method":    method,
		"Device":    deviceName(audit.ClientFrom(ctx).UserAgent),
		"Remaining": remaining,
		"At":        kitemail.FormatTime(store.Now().UTC()),
	}
	return notice.ToUser(ctx, repo.db, user.ID, name, methodID.String(), data)
}

// passkeysLeft says how many passkeys a person still has, for the email about one being removed.
func passkeysLeft(n int) string {
	if n == 1 {
		return "1 passkey"
	}
	return fmt.Sprintf("%d passkeys", n)
}
