// Checks audit coverage: every changing route writes a named audit event or sits on a reviewed list with its reason,
// and each event records the caller's address, user agent and device id. Also checks the shared Postgres stores keep
// retry keys, sign-in tries, rate limits and lockouts consistent across replicas without Redis, and that production
// refuses to start without the business Redis.

package main

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp/idptest"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/marketpolicy"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/marketsync"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/oauth"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// audited names the audit event each changing route writes.
var audited = map[string]string{
	"PATCH /admin/v1/markets/:market_id":                                                  "market.updated",
	"PATCH /admin/v1/platform-users/:user_id":                                             "platform_user.updated",
	"POST /admin/v1/access-grants":                                                        "access_grant.approved",
	"POST /admin/v1/access-grants/:grant_id/revoke":                                       "access_grant.revoked",
	"POST /admin/v1/apps/:app_id/close":                                                   "app.closed",
	"POST /admin/v1/apps/:app_id/data/customers/:customer_id/freeze":                      "customer.frozen",
	"POST /admin/v1/apps/:app_id/data/customers/:customer_id/unfreeze":                    "customer.unfrozen",
	"POST /admin/v1/apps/:app_id/go-live":                                                 "app.went_live",
	"POST /admin/v1/apps/:app_id/signing/pause":                                           "app.signing_paused",
	"POST /admin/v1/apps/:app_id/signing/resume":                                          "app.signing_resumed",
	"POST /admin/v1/apps/:app_id/suspend":                                                 "app.suspended",
	"POST /admin/v1/apps/:app_id/unsuspend":                                               "app.unsuspended",
	"POST /admin/v1/markets":                                                              "market.created",
	"POST /admin/v1/markets/sync":                                                         "market_sync.triggered",
	"POST /admin/v1/organizations/:org_id/business-check/approve":                         "organization.kyb_updated",
	"POST /admin/v1/organizations/:org_id/business-check/documents/:document_id/link":     "business_check.document_opened",
	"POST /admin/v1/organizations/:org_id/business-check/reject":                          "organization.kyb_updated",
	"POST /admin/v1/organizations/:org_id/business-check/request-documents":               "business_check.documents_requested",
	"POST /admin/v1/organizations/:org_id/kyb":                                            "organization.kyb_updated",
	"POST /console/v1/organizations/:org_id/business-check/documents":                     "business_check.document_added",
	"POST /console/v1/organizations/:org_id/business-check/documents/:document_id/remove": "business_check.document_removed",
	"POST /console/v1/organizations/:org_id/business-check/submit":                        "business_check.submitted",
	"PUT /console/v1/organizations/:org_id/business-check":                                "business_check.updated",
	"POST /admin/v1/organizations/:org_id/status":                                         "organization.status_changed",
	"POST /admin/v1/platform-users":                                                       "platform_user.created",
	"PUT /admin/v1/apps/:app_id/capabilities/:capability/decision":                        "app.capability_decided",
	"PUT /admin/v1/apps/:app_id/data/customers/:customer_id/risk-state":                   "customer.risk_state_set",

	"POST /console/v1/sessions/revoke-others":                                                                 "console_session.others_ended",
	"DELETE /console/v1/sessions/:session_id":                                                                 "console_session.ended",
	"PATCH /console/v1/organizations/:org_id":                                                                 "organization.updated",
	"PATCH /console/v1/organizations/:org_id/apps/:app_id":                                                    "app.updated",
	"PATCH /console/v1/organizations/:org_id/apps/:app_id/agents/:agent_id":                                   "agent.updated",
	"PATCH /console/v1/organizations/:org_id/apps/:app_id/webhooks/:webhook_id":                               "webhook_endpoint.updated",
	"PATCH /console/v1/organizations/:org_id/members/:member_id":                                              "member.role_changed",
	"PATCH /console/v1/organizations/:org_id/sso-connections/:id":                                             "sso_connection.updated",
	"POST /console/v1/auth/email/finish":                                                                      "console_session.signed_in",
	"POST /console/v1/auth/google/finish":                                                                     "console_session.signed_in",
	"POST /console/v1/auth/login/finish":                                                                      "console_session.signed_in",
	"POST /console/v1/auth/logout":                                                                            "console_session.ended",
	"POST /console/v1/auth/sso/finish":                                                                        "console_session.signed_in",
	"POST /console/v1/invites/:invite_id/decline":                                                             "invite.revoked",
	"POST /console/v1/invites/:invite_id/accept":                                                              "invite.accepted",
	"POST /console/v1/invites/accept":                                                                         "invite.accepted",
	"POST /console/v1/mfa/recovery-codes":                                                                     "console_mfa.recovery_codes_regenerated",
	"POST /console/v1/mfa/totp":                                                                               "console_mfa.totp_enrolled",
	"POST /console/v1/mfa/totp/confirm":                                                                       "console_mfa.totp_confirmed",
	"POST /console/v1/mfa/totp/revoke":                                                                        "console_mfa.totp_revoked",
	"POST /console/v1/organizations":                                                                          "organization.created",
	"POST /console/v1/organizations/:org_id/apps":                                                             "app.created",
	"POST /console/v1/organizations/:org_id/apps/:app_id/agents":                                              "agent.created",
	"POST /console/v1/organizations/:org_id/apps/:app_id/agents/:agent_id/pause":                              "agent.paused",
	"POST /console/v1/organizations/:org_id/apps/:app_id/agents/:agent_id/resume":                             "agent.resumed",
	"POST /console/v1/organizations/:org_id/apps/:app_id/agents/pause-all":                                    "agent.paused",
	"POST /console/v1/organizations/:org_id/apps/:app_id/agents/resume-all":                                   "agent.resumed",
	"POST /console/v1/organizations/:org_id/apps/:app_id/agents/:agent_id/retire":                             "agent.retired",
	"POST /console/v1/organizations/:org_id/apps/:app_id/api-keys":                                            "api_key.created",
	"POST /console/v1/organizations/:org_id/apps/:app_id/oauth/requests/:request_id/approve":                  "api_key.created",
	"POST /oauth/revoke":                                                                                      "api_key.revoked",
	"POST /console/v1/organizations/:org_id/apps/:app_id/api-keys/:api_key_id/revoke":                         "api_key.revoked",
	"POST /console/v1/organizations/:org_id/apps/:app_id/api-keys/:api_key_id/rotate":                         "api_key.rotated",
	"POST /console/v1/organizations/:org_id/apps/:app_id/copy/settings":                                       "copy_settings.saved",
	"POST /console/v1/organizations/:org_id/apps/:app_id/copy/traders/:trader_id/approve":                     "copy_trader.approved",
	"POST /console/v1/organizations/:org_id/apps/:app_id/copy/traders/:trader_id/delist":                      "copy_trader.delisted",
	"POST /console/v1/organizations/:org_id/apps/:app_id/copy/traders/:trader_id/reject":                      "copy_trader.rejected",
	"POST /console/v1/organizations/:org_id/apps/:app_id/copy/traders/:trader_id/pause":                       "copy_trader.paused",
	"POST /console/v1/organizations/:org_id/apps/:app_id/copy/traders/:trader_id/resume":                      "copy_trader.resumed",
	"POST /console/v1/organizations/:org_id/apps/:app_id/customers/:customer_id/freeze":                       "customer.frozen",
	"POST /console/v1/organizations/:org_id/apps/:app_id/customers/:customer_id/unfreeze":                     "customer.unfrozen",
	"POST /console/v1/organizations/:org_id/apps/:app_id/close":                                               "app.closed",
	"POST /console/v1/organizations/:org_id/apps/:app_id/signing/pause":                                       "app.signing_paused",
	"POST /console/v1/organizations/:org_id/apps/:app_id/signing/resume":                                      "app.signing_resumed",
	"POST /console/v1/organizations/:org_id/apps/:app_id/tier-limits/:tier":                                   "app.tier_limit_saved",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/trading-policy":                                       "trading_policy.updated",
	"POST /console/v1/organizations/:org_id/apps/:app_id/webhooks":                                            "webhook_endpoint.created",
	"POST /console/v1/organizations/:org_id/apps/:app_id/webhooks/:webhook_id/disable":                        "webhook_endpoint.disabled",
	"POST /console/v1/organizations/:org_id/apps/:app_id/webhooks/:webhook_id/enable":                         "webhook_endpoint.enabled",
	"POST /console/v1/organizations/:org_id/apps/:app_id/webhooks/:webhook_id/delete":                         "webhook_endpoint.deleted",
	"POST /console/v1/organizations/:org_id/apps/:app_id/webhooks/:webhook_id/test":                           "webhook_endpoint.test_queued",
	"POST /console/v1/organizations/:org_id/apps/:app_id/webhooks/:webhook_id/deliveries/:delivery_id/resend": "webhook_endpoint.delivery_resent",
	"POST /console/v1/organizations/:org_id/apps/:app_id/webhooks/:webhook_id/rotate-secret":                  "webhook_endpoint.secret_rotated",
	"POST /console/v1/organizations/:org_id/invites":                                                          "invite.created",
	"POST /console/v1/organizations/:org_id/invites/:invite_id/resend":                                        "invite.resent",
	"POST /console/v1/organizations/:org_id/invites/:invite_id/revoke":                                        "invite.revoked",
	"POST /console/v1/organizations/:org_id/legal-acceptances":                                                "legal.accepted",
	"POST /console/v1/organizations/:org_id/members/:member_id/remove":                                        "member.removed",
	"POST /console/v1/organizations/:org_id/members/leave":                                                    "member.left",
	"POST /console/v1/organizations/:org_id/sso-connections":                                                  "sso_connection.created",
	"POST /console/v1/organizations/:org_id/sso-connections/:id/disable":                                      "sso_connection.disabled",
	"POST /console/v1/organizations/:org_id/sso-connections/:id/sync":                                         "sso_connection.activated",
	"POST /console/v1/organizations/:org_id/sso-connections/:id/test":                                         "sso_connection.tested",
	"POST /console/v1/passkeys/:passkey_id/revoke":                                                            "console_passkey.revoked",
	"PATCH /console/v1/passkeys/:passkey_id":                                                                  "console_passkey.renamed",
	"POST /console/v1/passkeys/finish":                                                                        "console_passkey.added",
	"POST /console/v1/organizations/:org_id/apps/:app_id/trading-fee":                                         "app.trading_fee_saved",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referral-codes":                                      "referral_code.created",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referral-codes/auto":                                 "referral_code.created",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referral-codes/:code_id/disable":                     "referral_code.disabled",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referral-codes/:code_id/enable":                      "referral_code.enabled",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referral-settings":                                   "referral_settings.saved",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referrals/:referral_id/approve":                      "referral.approved",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referrals/:referral_id/void":                         "referral.voided",
	"PUT /console/v1/organizations/:org_id/signin-rules":                                                      "organization.signin_rules_updated",
	"PUT /console/v1/organizations/:org_id/session-limits":                                                    "organization.session_limits_updated",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/payout-approval-policy":                               "payout_approval_policy.updated",
	"POST /console/v1/organizations/:org_id/apps/:app_id/payouts/:payout_id/approve":                          "payout_approval.approved",
	"POST /console/v1/organizations/:org_id/apps/:app_id/payouts/:payout_id/reject":                           "payout_approval.rejected",
	"PATCH /console/v1/organizations/:org_id/apps/:app_id/customers/:customer_id":                             "customer.updated",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/access":                                               "app.access_changed",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/customers/:customer_id/risk-state":                    "customer.risk_state_set",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/customers/:customer_id/country":                       "customer.updated",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/markets/:market_id":                                   "app.market_updated",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/market-policy":                                        "app.market_policy_updated",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/products/:product":                                    "app.product_enabled",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/prediction-venues/:venue":                             "app.prediction_venue_enabled",
	"PUT /console/v1/organizations/:org_id/apps/:app_id/mcp/tools":                                            "app.mcp_tools_changed",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referral-rewards/:reward_id/paid":                    "referral_reward.marked_paid",
	"POST /console/v1/organizations/:org_id/apps/:app_id/referral-rewards/:reward_id/cancel":                  "referral_reward.cancelled",
	"POST /console/v1/organizations/:org_id/apps/:app_id/payout-destinations":                                 "payout_destination.created",
	"POST /console/v1/organizations/:org_id/apps/:app_id/payouts":                                             "payout.requested",
	"POST /console/v1/organizations/:org_id/apps/:app_id/treasury/deposit-addresses":                          "deposit_addresses.created",
	"DELETE /console/v1/organizations/:org_id/apps/:app_id/payout-destinations/:destination_id":               "payout_destination.removed",

	"PATCH /v1/copy/traders/:trader_id":         "copy_trader.updated",
	"PATCH /v1/customers/:customer_id":          "customer.updated",
	"POST /v1/copy/follows":                     "copy_follow.started",
	"POST /v1/copy/follows/:follow_id/pause":    "copy_follow.paused",
	"POST /v1/copy/follows/:follow_id/resume":   "copy_follow.resumed",
	"POST /v1/copy/follows/:follow_id/stop":     "copy_follow.stopped",
	"POST /v1/copy/traders":                     "copy_trader.registered",
	"POST /v1/copy/traders/:trader_id/withdraw": "copy_trader.withdrawn",
	"POST /v1/customers":                        "customer.created",
	"POST /v1/referral-codes":                   "referral_code.created",
	"POST /v1/referral-codes/auto":              "referral_code.created",
	"POST /v1/referral-codes/:code_id/disable":  "referral_code.disabled",
	"POST /v1/referral-codes/:code_id/enable":   "referral_code.enabled",
	"POST /v1/referrals":                        "referral.linked",
	"POST /v1/referrals/:referral_id/void":      "referral.voided",
	"POST /v1/customers/:customer_id/close":     "customer.closed",
	"POST /v1/customers/:customer_id/erase":     "customer.erased",
	"POST /v1/customers/:customer_id/freeze":    "customer.frozen",
	"POST /v1/customers/:customer_id/unfreeze":  "customer.unfrozen",

	"PATCH /v1/app":                                                "app.updated",
	"PATCH /v1/webhooks/:webhook_id":                               "webhook_endpoint.updated",
	"POST /v1/agents/:agent_id/pause":                              "agent.paused",
	"POST /v1/agents/:agent_id/retire":                             "agent.retired",
	"POST /v1/agents/pause-all":                                    "agent.paused",
	"POST /v1/app/signing/pause":                                   "app.signing_paused",
	"POST /v1/copy/settings":                                       "copy_settings.saved",
	"POST /v1/copy/traders/:trader_id/approve":                     "copy_trader.approved",
	"POST /v1/copy/traders/:trader_id/delist":                      "copy_trader.delisted",
	"POST /v1/copy/traders/:trader_id/pause":                       "copy_trader.paused",
	"POST /v1/copy/traders/:trader_id/reject":                      "copy_trader.rejected",
	"POST /v1/copy/traders/:trader_id/resume":                      "copy_trader.resumed",
	"POST /v1/referral-settings":                                   "referral_settings.saved",
	"POST /v1/referrals/:referral_id/approve":                      "referral.approved",
	"POST /v1/tier-limits/:tier":                                   "app.tier_limit_saved",
	"PUT /v1/trading-policy":                                       "trading_policy.updated",
	"POST /v1/trading-fee":                                         "app.trading_fee_saved",
	"POST /v1/webhooks/:webhook_id/delete":                         "webhook_endpoint.deleted",
	"POST /v1/webhooks/:webhook_id/deliveries/:delivery_id/resend": "webhook_endpoint.delivery_resent",
	"POST /v1/webhooks/:webhook_id/disable":                        "webhook_endpoint.disabled",
	"POST /v1/webhooks/:webhook_id/enable":                         "webhook_endpoint.enabled",
	"POST /v1/webhooks/:webhook_id/test":                           "webhook_endpoint.test_queued",
	"PUT /v1/customers/:customer_id/risk-state":                    "customer.risk_state_set",
	"PUT /v1/customers/:customer_id/country":                       "customer.updated",
	"PUT /v1/market-policy":                                        "app.market_policy_updated",
	"PUT /v1/markets/:market_id":                                   "app.market_updated",
	"PUT /v1/prediction-venues/:venue":                             "app.prediction_venue_enabled",
	"PUT /v1/products/:product":                                    "app.product_enabled",
}

// settingsWrites are the API key routes that change the app's everyday settings, which only a live secret server key may call.
var settingsWrites = []string{
	"PATCH /v1/app",
	"PATCH /v1/webhooks/:webhook_id",
	"POST /v1/agents/:agent_id/pause",
	"POST /v1/agents/:agent_id/retire",
	"POST /v1/agents/pause-all",
	"POST /v1/app/signing/pause",
	"POST /v1/copy/settings",
	"POST /v1/copy/traders/:trader_id/approve",
	"POST /v1/copy/traders/:trader_id/delist",
	"POST /v1/copy/traders/:trader_id/pause",
	"POST /v1/copy/traders/:trader_id/reject",
	"POST /v1/copy/traders/:trader_id/resume",
	"POST /v1/referral-settings",
	"POST /v1/referrals/:referral_id/approve",
	"POST /v1/tier-limits/:tier",
	"PUT /v1/trading-policy",
	"POST /v1/trading-fee",
	"POST /v1/webhooks/:webhook_id/delete",
	"POST /v1/webhooks/:webhook_id/deliveries/:delivery_id/resend",
	"POST /v1/webhooks/:webhook_id/disable",
	"POST /v1/webhooks/:webhook_id/enable",
	"POST /v1/webhooks/:webhook_id/test",
	"PUT /v1/customers/:customer_id/country",
	"PUT /v1/customers/:customer_id/risk-state",
	"PUT /v1/market-policy",
	"PUT /v1/markets/:market_id",
	"PUT /v1/prediction-venues/:venue",
	"PUT /v1/products/:product",
}

// unaudited names each changing route that writes no audit event, with the reason that was reviewed.
var unaudited = map[string]string{
	"POST /console/v1/auth/email/begin":                "only asks the provider to send a code and changes nothing here; a failed finish is a security.auth_failed event",
	"POST /console/v1/auth/google/begin":               "only returns the Google address to open; nothing changes until finish",
	"POST /console/v1/auth/login/begin":                "only returns a passkey challenge; nothing changes until finish",
	"POST /console/v1/auth/sso/begin":                  "only returns the identity provider address to open; nothing changes until finish",
	"POST /console/v1/mfa/verify":                      "marks the caller's own session as second-factor checked; a wrong code is a security.mfa_failed event and a recovery code is console_mfa.recovery_code_used",
	"POST /console/v1/passkeys/begin":                  "only returns a passkey challenge; the passkey is added and audited at finish",
	"POST /console/v1/session/organization":            "chooses which organization the caller's own session shows; no data or permission changes",
	"POST /v1/mcp":                                     "MCP JSON-RPC endpoint; each settings tool records its own audit event through the same service as its REST route, and place_order, cancel_order, modify_order and claim_payout only call routing with the caller's own key, where the order is recorded",
	"POST /internal/v1/api-keys/verify":                "read-only key check for routing; only the key's last use is touched and an address or website refusal is a security.access_denied event",
	"DELETE /v1/mcp":                                   "always answers 405 Method Not Allowed; nothing is changed",
	"POST /oauth/register":                             "saves an MCP client's own name and redirect addresses, which grant nothing until a console user approves a sign-in",
	"POST /oauth/token":                                "swaps a code or refresh token for new tokens of an approval already audited as api_key.created; a replay revokes the key as api_key.revoked",
	"POST /console/v1/oauth/requests/:request_id/deny": "refuses an MCP client's pending sign-in; nothing is granted and no app data changes",
}

// engine builds the real routes of every module on a fresh test database.
func engine(t *testing.T) *gin.Engine {
	t.Helper()
	return engineOn(t, testdb.New(t))
}

// engineOn builds the real routes of every module on the given test database.
func engineOn(t *testing.T, db *postgres.DB) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	sealer, err := secret.NewLocalSealer(base64.StdEncoding.EncodeToString([]byte(uuid.NewString()[:32])))
	require.NoError(t, err)
	cfg := config.Config{Console: config.Console{
		SessionTTL: time.Hour, MFAWindow: time.Minute, InviteTTL: time.Hour, CeremonyTTL: time.Minute,
		WebAuthnRPID: "localhost", WebAuthnRPName: "Test", WebAuthnOrigins: []string{"https://localhost"}, TOTPIssuer: "Test", RecoveryCodes: 4,
	}}
	cfg.Server.RequestTimeout, cfg.Server.MaxBodyBytes = time.Minute, 1<<20
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "test-staff", JWKSURL: "https://issuer.invalid/jwks.json", Kind: auth.User})
	require.NoError(t, err)
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: "test", StaffIssuer: "test-staff", MFAWindow: time.Minute, LastUsedEvery: time.Minute, RateLimitRPS: 1000, RateLimitBurst: 1000,
		IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(100), AppStore: middleware.NewMemoryIdempotencyStore(100),
	})
	e := gin.New()
	signIn := oauth.NewService(db.DB, sealer, credential.NewService(db.DB, sealer, time.Hour), cfg.MCP, zap.NewNop())
	deps := httpapi.Deps{DB: db, Log: zap.NewNop(), Sealer: sealer, Cfg: cfg, Errors: httpapi.NewErrorMapper(), IDP: idptest.New(), MCPTokens: signIn}
	httpapi.Register(e, deps, guards, "{}", modules(marketsync.New(db.DB, nil, marketsync.Config{Venues: []string{"jupiter"}}, nil), marketpolicy.New(db.DB, marketpolicy.Config{}, nil), newUpstreams(cfg, nil), signIn)...)
	return e
}

// source returns every non-test Go file of the service joined together.
func source(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir("../../internal", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		data, err := os.ReadFile(path)
		b.Write(data)
		return err
	})
	require.NoError(t, err)
	return b.String()
}

// TestEveryWriteIsAudited checks that each changing route is either audited with a real action or listed with a reason, and nothing listed is stale.
func TestEveryWriteIsAudited(t *testing.T) {
	e := engine(t)
	code := source(t)
	seen := map[string]bool{}
	var missing []string
	for _, r := range e.Routes() {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			continue
		}
		route := r.Method + " " + r.Path
		seen[route] = true
		action, ok := audited[route]
		reason, skipped := unaudited[route]
		switch {
		case ok && skipped:
			t.Errorf("%s is both audited and listed as unaudited", route)
		case ok:
			require.Contains(t, code, `"`+action+`"`, "%s names an action the code never writes", route)
		case skipped:
			require.NotEmpty(t, strings.TrimSpace(reason), route)
		default:
			missing = append(missing, route)
		}
	}
	sort.Strings(missing)
	require.Empty(t, missing, "changing routes with no audit event and no reviewed reason")
	for route := range audited {
		require.True(t, seen[route], "audited route %s no longer exists", route)
	}
	for route := range unaudited {
		require.True(t, seen[route], "unaudited route %s no longer exists", route)
	}
}

// TestRoutesCarryTheClient checks that a route added after Register sees the caller's address, user agent and device id.
func TestRoutesCarryTheClient(t *testing.T) {
	e := engine(t)
	var got audit.Client
	e.POST("/probe", func(c *gin.Context) { got = audit.ClientFrom(c.Request.Context()) })
	req := httptest.NewRequest(http.MethodPost, "/probe", nil)
	req.RemoteAddr = "203.0.113.7:4000"
	req.Header.Set("User-Agent", "console/1.0")
	req.Header.Set(middleware.DeviceIDHeader, "device-1")
	e.ServeHTTP(httptest.NewRecorder(), req)
	require.Equal(t, audit.Client{IP: "203.0.113.7", UserAgent: "console/1.0", DeviceID: "device-1"}, got)
}

// TestSharedStoresLiveInPostgres builds the shared stores twice, as two replicas without Redis would, and checks
// they agree on retry keys, sign-in tries and rate limits through Postgres, and that production refuses no Redis.
func TestSharedStoresLiveInPostgres(t *testing.T) {
	db := testdb.New(t)
	ctx := t.Context()
	cfg := config.Config{}
	cfg.Server.ServiceName, cfg.Server.IdempotencyLock, cfg.Secrets.SealKey = "vendoring", time.Minute, "seal"
	cfg.Server.AppEnv = config.EnvProduction
	_, err := newSharedStores(ctx, cfg, db, zap.NewNop())
	require.Error(t, err, "production needs the business Redis")
	cfg.Server.AppEnv = "development"
	a, err := newSharedStores(ctx, cfg, db, zap.NewNop())
	require.NoError(t, err)
	b, err := newSharedStores(ctx, cfg, db, zap.NewNop())
	require.NoError(t, err)

	claim, outcome, err := a.retries.Claim(ctx, "write-1", "f", time.Hour)
	require.NoError(t, err)
	require.Equal(t, middleware.ClaimAcquired, outcome)
	_, outcome, err = b.retries.Claim(ctx, "write-1", "f", time.Hour)
	require.NoError(t, err)
	require.Equal(t, middleware.ClaimInFlight, outcome, "the other replica sees the running write")
	claim.Completed, claim.Status, claim.Body = true, http.StatusCreated, []byte(`{"ok":true}`)
	require.NoError(t, a.retries.Complete(ctx, "write-1", claim, time.Hour))
	_, outcome, err = b.retries.Claim(ctx, "write-1", "f", time.Hour)
	require.NoError(t, err)
	require.Equal(t, middleware.ClaimReplay, outcome)

	_, outcome, err = a.attempts.Claim(ctx, "try:0", "signin", time.Hour)
	require.NoError(t, err)
	require.Equal(t, middleware.ClaimAcquired, outcome)
	_, outcome, err = b.attempts.Claim(ctx, "try:0", "signin", time.Hour)
	require.NoError(t, err)
	require.Equal(t, middleware.ClaimInFlight, outcome, "a counted try holds its slot on every replica")

	admitted := 0
	for i := range 6 {
		store := []*sharedStores{&a, &b}[i%2]
		if wait, err := store.limits.Take(context.Background(), "ip:1.2.3.4", 0.001, 3); err == nil && wait == 0 {
			admitted++
		}
	}
	require.Equal(t, 3, admitted, "two replicas share one allowance")
}

// TestSettingsWritesNeedServerKey checks every settings change open to API keys, and the MCP pause_signing tool, refuse agent and test keys, and a live server key needs a retry key on REST.
func TestSettingsWritesNeedServerKey(t *testing.T) {
	db := testdb.New(t)
	e := engineOn(t, db)
	app := testdb.App(t, db, testdb.Organization(t, db))
	_, err := db.NewUpdate().Model((*model.App)(nil)).Set("status = ?", "live").Where("app_id = ?", app.AppID).Exec(context.Background())
	require.NoError(t, err)
	agent := testdb.Agent(t, db, app)
	_, server := testdb.APIKey(t, db, app, apikey.KindSecret, "live", nil, apikey.Scopes...)
	_, test := testdb.APIKey(t, db, app, apikey.KindSecret, "test", nil, apikey.Scopes...)
	_, agentKey := testdb.APIKey(t, db, app, apikey.KindAgent, "live", &agent.ID, apikey.Scopes...)
	routes := map[string]bool{}
	for _, r := range e.Routes() {
		routes[r.Method+" "+r.Path] = true
	}
	param := regexp.MustCompile(`:[a-z_]+`)
	for _, route := range settingsWrites {
		require.True(t, routes[route], route)
		method, path, _ := strings.Cut(route, " ")
		path = param.ReplaceAllLiteralString(path, uuid.NewString())
		send := func(token, key string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			if key != "" {
				req.Header.Set(middleware.IdempotencyKeyHeader, key)
			}
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			return rec
		}
		rec := send(agentKey, uuid.NewString())
		require.Equal(t, http.StatusForbidden, rec.Code, route)
		require.Contains(t, rec.Body.String(), authn.CodeServerKeyRequired, route)
		rec = send(test, uuid.NewString())
		require.Equal(t, http.StatusForbidden, rec.Code, route)
		require.Contains(t, rec.Body.String(), authn.CodeTestKeyReadOnly, route)
		require.Equal(t, http.StatusBadRequest, send(server, "").Code, route)
	}

	tool := func(token string) string {
		req := httptest.NewRequest(http.MethodPost, "/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pause_signing","arguments":{"reason":"incident"}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}
	require.Contains(t, tool(test), authn.CodeTestKeyReadOnly)
	require.Contains(t, tool(agentKey), authn.CodeServerKeyRequired)
	require.Contains(t, tool(server), "signing_paused_at")
	var paused model.App
	require.NoError(t, db.NewSelect().Model(&paused).Where("app_id = ?", app.AppID).Scan(context.Background()))
	require.Equal(t, audit.ActorAPIKey, *paused.SigningPausedActorType)
}
