// Tests the settings checks: good webhook settings pass, a claim too short for one send or a zero count is
// refused, APP_ENV only accepts the three known deployments, release mode needs ROUTING_URL, API log retention
// defaults to 30 days in batches of 5000, the invite link must be https or local with no query, and staff tokens
// default to EdDSA and ES256 with RS256 only when listed for the staff issuer.

package config

import (
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/caarlos0/env/v11"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// TestWebhooksValidate checks the dispatcher settings are refused when a claim could run out during one send or a count is zero.
func TestWebhooksValidate(t *testing.T) {
	good := Webhooks{Batch: 10, Lease: 5 * time.Minute, Interval: 2 * time.Second, Timeout: 10 * time.Second, MaxAttempts: 15, DisableAfter: 50}
	require.NoError(t, good.Validate())

	short := good
	short.Lease = 15 * time.Second
	require.ErrorContains(t, short.Validate(), "WEBHOOK_LEASE")

	zero := good
	zero.Batch = 0
	require.ErrorContains(t, zero.Validate(), "WEBHOOK_BATCH")

	never := good
	never.DisableAfter = 0
	require.ErrorContains(t, never.Validate(), "WEBHOOK_DISABLE_AFTER_FAILURES")
}

// TestAppEnv checks only development, sandbox and production are accepted as APP_ENV.
func TestAppEnv(t *testing.T) {
	var s Server
	require.NoError(t, env.Parse(&s))
	for _, name := range []string{EnvDevelopment, EnvSandbox, EnvProduction} {
		s.AppEnv = name
		require.NoError(t, s.Validate(), name)
	}
	s.AppEnv = "prod"
	require.ErrorContains(t, s.Validate(), "APP_ENV")
}

// TestIdempotencyLockOutlivesRequest checks a retry key's lock must last longer than the longest request.
func TestIdempotencyLockOutlivesRequest(t *testing.T) {
	var s Server
	require.NoError(t, env.Parse(&s))
	require.NoError(t, s.Validate())
	s.IdempotencyLock = s.RequestTimeout
	require.ErrorContains(t, s.Validate(), "IDEMPOTENCY_LOCK")
}

// TestBusinessRedisNames checks the business Redis is read from REDIS_BUSINESS_*, the old REDIS_* names still work
// with a warning naming both, and the two set to different values stop startup.
func TestBusinessRedisNames(t *testing.T) {
	t.Run("new name", func(t *testing.T) {
		t.Setenv("REDIS_BUSINESS_ADDRS", "new:6379,new2:6379")
		r, err := loadRedis()
		require.NoError(t, err)
		require.Equal(t, []string{"new:6379", "new2:6379"}, r.Addrs)
		require.Empty(t, r.Warnings)
	})
	t.Run("old name with a warning", func(t *testing.T) {
		t.Setenv("REDIS_ADDRS", "old:6379")
		t.Setenv("REDIS_TLS", "true")
		r, err := loadRedis()
		require.NoError(t, err)
		require.Equal(t, []string{"old:6379"}, r.Addrs)
		require.True(t, r.TLS)
		require.Len(t, r.Warnings, 2)
		require.Contains(t, r.Warnings[0], "REDIS_ADDRS")
		require.Contains(t, r.Warnings[0], "REDIS_BUSINESS_ADDRS")
	})
	t.Run("conflict", func(t *testing.T) {
		t.Setenv("REDIS_ADDRS", "old:6379")
		t.Setenv("REDIS_BUSINESS_ADDRS", "new:6379")
		_, err := loadRedis()
		require.ErrorContains(t, err, "REDIS_ADDRS and REDIS_BUSINESS_ADDRS are both set and differ")
	})
}

// TestMarketSyncValidate checks the sync defaults pass, the routing address must be https or local http, bad counts are refused, and a signing key needs its id.
func TestMarketSyncValidate(t *testing.T) {
	var m MarketSync
	require.NoError(t, env.Parse(&m))
	require.NoError(t, m.Validate())
	require.False(t, m.Enabled())
	require.Equal(t, []string{"jupiter", "phoenix", "world", "hyperliquid", "jupiter_pm"}, m.Venues)
	require.Equal(t, 3, m.DelistAfter)
	require.Equal(t, 20, m.MaxDelistPct)

	for raw, ok := range map[string]bool{"https://routing.internal": true, "http://localhost:8080": true, "http://routing.internal": false, "https://u:p@routing": false} {
		c := m
		c.RoutingURL = raw
		if ok {
			require.NoError(t, c.Validate(), raw)
		} else {
			require.ErrorContains(t, c.Validate(), "ROUTING_URL", raw)
		}
	}
	bad := m
	bad.DelistAfter, bad.MaxDelistPct = 0, 101
	require.ErrorContains(t, bad.Validate(), "MARKET_SYNC_DELIST_AFTER")
	require.ErrorContains(t, bad.Validate(), "MARKET_SYNC_MAX_DELIST_PCT")

	a := Auth{Audience: "x", SigningKey: "key"}
	require.ErrorContains(t, a.Validate(), "AUTH_SIGNING_KEY_ID")
}

// TestWalletValidate checks the wallet defaults pass with the wallet off, the address must be https or local http, and the audience must be set.
func TestWalletValidate(t *testing.T) {
	var w Wallet
	require.NoError(t, env.Parse(&w))
	require.NoError(t, w.Validate())
	require.False(t, w.Enabled())
	require.Equal(t, "ultrafinance-wallet-service", w.Audience)
	for raw, ok := range map[string]bool{"https://wallet.internal": true, "http://127.0.0.1:8082": true, "http://wallet.internal": false, "https://wallet.internal?x=1": false} {
		c := w
		c.URL = raw
		if ok {
			require.NoError(t, c.Validate(), raw)
			require.True(t, c.Enabled())
		} else {
			require.ErrorContains(t, c.Validate(), "WALLET_URL", raw)
		}
	}
	w.Audience = ""
	require.ErrorContains(t, w.Validate(), "WALLET_AUDIENCE")
}

// TestDocumentsValidate checks the document bucket is off by default, needs a region once set and takes its access keys only as a pair.
func TestDocumentsValidate(t *testing.T) {
	var d Documents
	require.NoError(t, env.Parse(&d))
	require.NoError(t, d.Validate())
	require.False(t, d.Enabled())
	require.Equal(t, "business-checks", d.Prefix)
	d.Bucket = "documents"
	require.ErrorContains(t, d.Validate(), "DOCUMENTS_S3_REGION")
	d.Region, d.AccessKeyID = "us-east-1", "key"
	require.ErrorContains(t, d.Validate(), "DOCUMENTS_S3_SECRET_ACCESS_KEY")
	d.SecretAccessKey = "secret"
	require.NoError(t, d.Validate())
	require.True(t, d.Enabled())
	require.Equal(t, "documents", d.Kit().Bucket)
	require.Equal(t, "business-checks", d.Kit().KeyPrefix)
}

// TestMCPValidate checks the MCP settings default to local addresses, refuse an empty, plain http or query-carrying routing address, an issuer with a path and a lifetime that is not positive.
func TestMCPValidate(t *testing.T) {
	var m MCP
	require.NoError(t, env.Parse(&m))
	require.Equal(t, "http://localhost:8080", m.RoutingURL)
	require.Equal(t, "http://localhost:8081/v1/mcp", m.ResourceURL)
	require.NoError(t, m.Validate())
	withPath := m
	withPath.OAuthIssuer = "https://mcp.example.com/oauth"
	require.ErrorContains(t, withPath.Validate(), "MCP_OAUTH_ISSUER")
	noTTL := m
	noTTL.CodeTTL = 0
	require.ErrorContains(t, noTTL.Validate(), "_CODE_TTL")
	for raw, ok := range map[string]bool{"https://routing.internal": true, "": false, "http://routing.internal": false, "https://routing.internal?x=1": false} {
		c := m
		c.RoutingURL = raw
		if ok {
			require.NoError(t, c.Validate(), raw)
		} else {
			require.ErrorContains(t, c.Validate(), "MCP_ROUTING_URL", raw)
		}
	}
}

// TestReleaseNeedsRouting checks release mode refuses to start without ROUTING_URL while debug mode only runs without the sync.
func TestReleaseNeedsRouting(t *testing.T) {
	var c Config
	c.Server.GinMode = gin.ReleaseMode
	require.ErrorContains(t, c.requireRouting(), "ROUTING_URL must be set when GIN_MODE is release")
	c.Sync.RoutingURL = "https://routing.internal"
	require.NoError(t, c.requireRouting())
	c.Sync.RoutingURL = ""
	c.Server.GinMode = gin.DebugMode
	require.NoError(t, c.requireRouting())
	c.Server.GinMode = gin.TestMode
	require.NoError(t, c.requireRouting())
}

// TestMarketPolicyValidate checks the market policy defaults and that a zero count is refused.
func TestMarketPolicyValidate(t *testing.T) {
	var m MarketPolicy
	require.NoError(t, env.Parse(&m))
	require.NoError(t, m.Validate())
	require.Equal(t, 7, m.WatchDays)
	require.Equal(t, 25, m.BulkThreshold)
	require.Equal(t, 50, m.MaxNotifyPerHour)
	require.Equal(t, 20, m.DigestTop)
	m.BulkThreshold = 0
	require.ErrorContains(t, m.Validate(), "MARKET_POLICY")
}

// TestAPILogValidate checks the API log retention defaults and that a zero retention or batch is refused.
func TestAPILogValidate(t *testing.T) {
	var a APILog
	require.NoError(t, env.Parse(&a))
	require.NoError(t, a.Validate())
	require.Equal(t, 30*24*time.Hour, a.Retention)
	require.Equal(t, 5000, a.DeleteBatch)
	a.DeleteBatch = 0
	require.ErrorContains(t, a.Validate(), "API_LOG_DELETE_BATCH")
}

// TestInviteURL checks the invite link accepts https and local http pages and refuses anything else or a query.
func TestInviteURL(t *testing.T) {
	var c Console
	require.NoError(t, env.Parse(&c))
	require.NoError(t, c.Validate())
	for link, ok := range map[string]bool{
		"https://console.ultrafinance.xyz/invites/accept": true,
		"http://localhost:3000/invites/accept":            true,
		"http://console.ultrafinance.xyz/invites/accept":  false,
		"https://console.ultrafinance.xyz/accept?x=1":     false,
		"": false,
	} {
		c.InviteURL = link
		if ok {
			require.NoError(t, c.Validate(), link)
		} else {
			require.ErrorContains(t, c.Validate(), "CONSOLE_INVITE_URL", link)
		}
	}
}

// TestStaffAlgorithms checks staff tokens default to EdDSA and ES256, RS256 can be turned on for the staff issuer only, and unsafe methods are refused.
func TestStaffAlgorithms(t *testing.T) {
	environ := map[string]string{
		"AUTH_STAFF_ISSUER":    "ultrafinance-dev-staff",
		"AUTH_STAFF_JWKS_URL":  "http://localhost:8090/.well-known/jwks.json",
		"AUTH_SERVICE_ISSUERS": "ultrafinance-routing-service=http://localhost:8080/.well-known/jwks.json",
	}
	var a Auth
	require.NoError(t, env.ParseWithOptions(&a, env.Options{Environment: environ}))
	require.NoError(t, a.Validate())
	require.Equal(t, []string{"EdDSA", "ES256"}, a.StaffAlgorithms)

	environ["AUTH_STAFF_ISSUER"] = "stytch.com/project-live-00000000-0000-0000-0000-000000000000"
	environ["AUTH_STAFF_JWKS_URL"] = "https://api.stytch.com/v1/b2b/sessions/jwks/project-live-00000000-0000-0000-0000-000000000000"
	environ["AUTH_STAFF_ALGORITHMS"] = "RS256"
	environ["AUTH_STAFF_AUDIENCE"] = "project-live-00000000-0000-0000-0000-000000000000"
	a = Auth{}
	require.NoError(t, env.ParseWithOptions(&a, env.Options{Environment: environ}))
	require.NoError(t, a.Validate())
	issuers := a.Issuers()
	require.Equal(t, []string{"RS256"}, issuers[0].AllowedAlgs)
	require.Equal(t, "project-live-00000000-0000-0000-0000-000000000000", issuers[0].Audience)
	require.Equal(t, "ultrafinance-vendoring-service", a.Audience)
	require.Equal(t, auth.Service, issuers[1].Kind)
	require.Empty(t, issuers[1].AllowedAlgs)
	_, err := auth.NewJWKSFetcher(issuers...)
	require.NoError(t, err)

	for _, bad := range [][]string{{"HS256"}, {"none"}, {"RS512"}, {"ES256", "XX1"}} {
		a.StaffAlgorithms = bad
		require.ErrorContains(t, a.Validate(), "AUTH_STAFF_ALGORITHMS", bad)
	}
}

// TestBootstrapSubject checks the first admin's sign-in subject is optional but needs the rest of the admin settings.
func TestBootstrapSubject(t *testing.T) {
	full := Bootstrap{AdminID: "019a0000-0000-7000-8000-000000000001", AdminEmail: "ops@ultrafinance.xyz", AdminName: "Ops"}
	require.NoError(t, full.Validate())
	full.AdminSubject = "member-live-00000000-0000-0000-0000-000000000001"
	require.NoError(t, full.Validate())
	require.ErrorContains(t, (&Bootstrap{AdminSubject: full.AdminSubject}).Validate(), "BOOTSTRAP_PLATFORM_ADMIN_SUBJECT")
}
