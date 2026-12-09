// Package authn holds the guards that run before a handler and decide who is calling: each looks the caller or the app
// up (session by token hash, API key by key id, staff by sign-in subject, organization and app by public id, or by
// number for services) and stops the request or saves what it found. Also the rate limit and the two retry guards,
// which name the caller by identity or address. API keys are checked by the kit's apikey package.
package authn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/abuse"
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/counter"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
)

// These are the URL parameter names, token prefix and key kinds the guards read.
const (
	OrgParam              = "org_id"
	AppParam              = "app_id"
	SessionTokenPrefix    = "ufs_"
	statusActive          = "active"
	orgStatusClosed       = "closed"
	CodeMFARequired       = "mfa_required"
	CodeServerKeyRequired = "server_key_required"
	CodeTestKeyReadOnly   = apikey.CodeTestKeyReadOnly
)

// These are the names of the strict limits on sensitive routes; routes sharing a name share an allowance.
const (
	LimitSignIn = "signin"
	LimitMFA    = "mfa"
	LimitAPIKey = "api_key"
)

var errDenied = httperror.Unauthorized("unauthorized")

var errChannelDenied = httperror.New(http.StatusForbidden, apikey.CodeAgentAccessDenied, "this agent's keys cannot be used on this channel")

var errNotAllowed = httperror.Forbidden("forbidden")

var errNotStaff = httperror.Forbidden("not an active staff member")

// Config holds the settings the guards need.
type Config struct {
	Audience       string
	StaffIssuer    string
	MFAWindow      time.Duration
	SessionTTL     time.Duration
	LastUsedEvery  time.Duration
	RateLimitRPS   float64
	RateLimitBurst int
	IdempotencyTTL time.Duration
	KeyStore       middleware.IdempotencyStore
	AppStore       middleware.IdempotencyStore
	AttemptStore   middleware.IdempotencyStore
	RateStore      middleware.RateLimitStore
	FailureStore   middleware.FailureStore
	Abuse          abuse.Settings
	Log            *zap.Logger
}

// Guards builds the checks that decide who may call each group of routes.
type Guards struct {
	db       *bun.DB
	verifier *auth.Verifier
	keys     *apikey.Verifier
	shield   *abuse.Shield
	known    *tokenSet
	cfg      Config
}

// NewGuards returns guards that read callers from the database and check staff and service tokens with the verifier; with no attempt store given, tries are counted in memory.
func NewGuards(db *bun.DB, verifier *auth.Verifier, cfg Config) *Guards {
	if cfg.AttemptStore == nil {
		cfg.AttemptStore = middleware.NewMemoryIdempotencyStore(DefaultAttemptEntries)
	}
	shield := abuse.New(abuse.Config{Settings: cfg.Abuse, DB: db, Log: cfg.Log, Failures: cfg.FailureStore, Rates: cfg.RateStore})
	return &Guards{db: db, verifier: verifier, keys: apikey.NewVerifier(db, cfg.LastUsedEvery), shield: shield, known: newTokenSet(DefaultKnownTokens), cfg: cfg}
}

// RateLimit limits how fast one caller, or one address when nobody is signed in yet, may send requests, shared by every replica through the rate store.
func (g *Guards) RateLimit() gin.HandlerFunc {
	return g.shield.Limit("api", g.cfg.RateLimitRPS, g.cfg.RateLimitBurst, callerKey)
}

// MCPRateLimit limits MCP requests before sign-in: by address, except that a token the MCP guard has let in on this replica has its own allowance, so connector users who share an address do not throttle each other and a made-up token cannot get a fresh allowance.
func (g *Guards) MCPRateLimit() gin.HandlerFunc {
	return g.shield.Limit("mcp", g.cfg.RateLimitRPS, g.cfg.RateLimitBurst, g.mcpCallerKey)
}

// mcpCallerKey names an MCP request before sign-in: a digest of its token when that token has signed in here before, otherwise its address.
func (g *Guards) mcpCallerKey(c *gin.Context) string {
	if token, ok := auth.ExtractBearer(c.Request); ok && g.known.has(tokenDigest(token)) {
		return "token:" + tokenDigest(token)
	}
	return "ip:" + c.ClientIP()
}

// tokenDigest returns a short digest of a bearer token, so the token itself is never kept or used as a key.
func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:16])
}

// DefaultKnownTokens is how many signed-in MCP tokens one replica remembers for the rate limit before it starts over.
const DefaultKnownTokens = 100_000

// tokenSet remembers the digests of tokens that signed in, up to a fixed number, after which it starts over.
type tokenSet struct {
	mu   sync.Mutex
	max  int
	seen map[string]struct{}
}

// newTokenSet returns an empty set that holds at most max digests.
func newTokenSet(max int) *tokenSet {
	return &tokenSet{max: max, seen: map[string]struct{}{}}
}

// has reports whether the digest is in the set.
func (s *tokenSet) has(digest string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.seen[digest]
	return ok
}

// add puts the digest in the set, emptying the set first when it is full.
func (s *tokenSet) add(digest string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[digest]; !ok && len(s.seen) >= s.max {
		clear(s.seen)
	}
	s.seen[digest] = struct{}{}
}

// drop takes the digest out of the set.
func (s *tokenSet) drop(digest string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.seen, digest)
}

// Lockout refuses addresses and API keys with too many recent failed sign-ins and counts every 401 against them.
func (g *Guards) Lockout() gin.HandlerFunc {
	return g.shield.Lockout()
}

// Strict returns the tighter limits of a sensitive route, by address and by signed-in caller, under the given name.
func (g *Guards) Strict(name string) []gin.HandlerFunc {
	return g.shield.Strict(name, callerKey)
}

// Degraded reports whether the rate limit store has lost the business Redis and is counting in Postgres instead.
func (g *Guards) Degraded() bool {
	return counter.IsDegraded(g.cfg.RateStore)
}

// Shield returns the abuse protections, for recording refusals such as a wrong second factor code.
func (g *Guards) Shield() *abuse.Shield {
	return g.shield
}

// callerKey names the caller for rate limits and retry keys: the signed-in caller, otherwise their address.
func callerKey(c *gin.Context) string {
	if p := Principal(c); p != "" {
		return p
	}
	return "ip:" + c.ClientIP()
}

// Idempotency makes a console, admin or internal write safe to retry with an Idempotency-Key header.
func (g *Guards) Idempotency() gin.HandlerFunc {
	return middleware.Idempotency(g.cfg.IdempotencyTTL,
		middleware.WithIdempotencyStore(g.cfg.KeyStore),
		middleware.WithKeyScope(callerKey),
	)
}

// KeyIdempotency makes an API key write safe to retry, keeping the stored answer in the app's own records.
func (g *Guards) KeyIdempotency() gin.HandlerFunc {
	return middleware.Idempotency(g.cfg.IdempotencyTTL,
		middleware.WithIdempotencyStore(g.cfg.AppStore),
		middleware.WithKeyScope(callerKey),
	)
}

// Service lets a request through only if it comes from another backend service holding the given scope.
func (g *Guards) Service(scope string) gin.HandlerFunc {
	return auth.RequireServiceJWT(g.verifier, g.cfg.Audience, scope)
}

// Staff returns the checks that let a request through only if it carries a staff token for an active platform user.
func (g *Guards) Staff() []gin.HandlerFunc {
	return []gin.HandlerFunc{auth.RequireUserJWT(g.verifier, g.cfg.Audience), g.staffUser}
}

// staffUser loads the active platform user whose sign-in subject is the checked staff token's sub, and answers 403 for a valid token of anyone else.
func (g *Guards) staffUser(c *gin.Context) {
	claims, ok := auth.ClaimsFrom(c)
	if !ok || claims.Issuer != g.cfg.StaffIssuer {
		deny(c, errDenied)
		return
	}
	var user model.PlatformUser
	err := g.db.NewSelect().Model(&user).Where("subject = ?", claims.Subject).Where("status = ?", statusActive).Scan(c.Request.Context())
	if failed(c, err, errNotStaff) {
		return
	}
	c.Set(staffKey{}, user)
	c.Next()
}

// StaffRole lets a staff request through only if the staff member holds one of the given roles; admin always passes.
func (g *Guards) StaffRole(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := Staff(c)
		if !ok || (user.Role != StaffAdmin && !slices.Contains(roles, user.Role)) {
			deny(c, errNotAllowed)
			return
		}
		c.Next()
	}
}

// StaffApp loads the app named in the URL for staff routes that manage the app itself, not its data.
func (g *Guards) StaffApp() gin.HandlerFunc {
	return g.setApp(g.appByPublicID)
}

// ServiceApp loads the app another backend service named in the URL, by its number or by its public id.
func (g *Guards) ServiceApp() gin.HandlerFunc {
	return g.setApp(g.appByAnyID)
}

// setApp loads the app with the given lookup and saves it on the request for the handler.
func (g *Guards) setApp(load func(*gin.Context) (model.App, bool)) gin.HandlerFunc {
	return func(c *gin.Context) {
		app, ok := load(c)
		if !ok {
			return
		}
		c.Set(appKey{}, app)
		c.Next()
	}
}

// Grant lets staff reach one app's data only while they hold a live break-glass grant of at least the given scope.
func (g *Guards) Grant(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := Staff(c)
		if !ok {
			deny(c, errDenied)
			return
		}
		app, ok := g.appByPublicID(c)
		if !ok {
			return
		}
		scopes := []string{GrantWrite}
		if scope == GrantRead {
			scopes = append(scopes, GrantRead)
		}
		exists, err := g.db.NewSelect().Model((*model.PlatformAccessGrant)(nil)).
			Where("platform_user_id = ?", user.ID).
			Where("app_id = ?", app.AppID).
			Where("scope in (?)", bun.List(scopes)).
			Where("revoked_at is null").
			Where("expires_at > now()").
			Exists(c.Request.Context())
		if failed(c, err, errNotAllowed) {
			return
		}
		if !exists {
			deny(c, httperror.Forbidden("a live access grant for this app is required"))
			return
		}
		c.Set(appKey{}, app)
		c.Next()
	}
}

// Session lets a request through only if it carries the token of a live console session of an active user that was not left idle past the idle limit of an organization that user holds a seat in.
func (g *Guards) Session() gin.HandlerFunc {
	return func(c *gin.Context) {
		token, ok := auth.ExtractBearer(c.Request)
		if !ok || !strings.HasPrefix(token, SessionTokenPrefix) {
			deny(c, errDenied)
			return
		}
		ctx := c.Request.Context()
		var session model.ConsoleSession
		err := g.db.NewSelect().Model(&session).
			Where("token_hash = ?", secret.Hash(token)).
			Where("revoked_at is null").
			Where("expires_at > now()").
			Scan(ctx)
		if failed(c, err, errDenied) {
			return
		}
		var user model.ConsoleUser
		err = g.db.NewSelect().Model(&user).Where("id = ?", session.ConsoleUserID).Where("status = ?", statusActive).Scan(ctx)
		if failed(c, err, errDenied) {
			return
		}
		idle, err := g.sessionIdle(ctx, session)
		if err != nil {
			httperror.Handle(c, err, nil)
			return
		}
		if idle {
			deny(c, errSessionExpired)
			return
		}
		g.touchSession(ctx, session, c.ClientIP())
		c.Set(consoleKey{}, ConsoleCaller{User: user, Session: session})
		c.Next()
	}
}

// touchSession records when and from where a session was last used, at most once per interval across every replica.
func (g *Guards) touchSession(ctx context.Context, session model.ConsoleSession, ip string) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	if session.LastSeenAt != nil && now.Sub(*session.LastSeenAt) < g.cfg.LastUsedEvery {
		return
	}
	_, err := g.db.NewUpdate().Model((*model.ConsoleSession)(nil)).
		Set("last_seen_at = ?", now).
		Set("last_seen_ip = ?", ip).
		Where("id = ?", session.ID).
		Where("last_seen_at is null or last_seen_at <= ?", now.Add(-g.cfg.LastUsedEvery)).
		Exec(ctx)
	if err != nil && g.cfg.Log != nil {
		g.cfg.Log.Warn("console session last seen update failed", zap.Error(err))
	}
}

// MFA lets a console request through only if the session passed a second factor recently.
func (g *Guards) MFA() gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := Console(c)
		if !ok || !g.mfaFresh(caller.Session) {
			deny(c, ErrMFARequired)
			return
		}
		c.Next()
	}
}

// Member lets a console request through only if the caller holds a live seat in the organization named in the URL, a single sign-on session's own configuration is still live, where that organization requires single sign-on the caller came in through it or is an owner, the session is within the organization's session limits, and it meets the organization's sign-in rules.
func (g *Guards) Member() gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := Console(c)
		publicID, err := uuid.Parse(c.Param(OrgParam))
		if !ok || err != nil {
			deny(c, httperror.NotFound("organization not found"))
			return
		}
		ctx := c.Request.Context()
		var org model.Organization
		err = g.db.NewSelect().Model(&org).Where("public_id = ?", publicID).Scan(ctx)
		if failed(c, err, httperror.NotFound("organization not found")) {
			return
		}
		pinned := caller.Session.OrganizationID
		if pinned != nil && *pinned != org.ID {
			deny(c, httperror.NotFound("organization not found"))
			return
		}
		var member model.OrgMember
		err = g.db.NewSelect().Model(&member).
			Where("organization_id = ?", org.ID).
			Where("console_user_id = ?", caller.User.ID).
			Where("removed_at is null").
			Scan(ctx)
		if failed(c, err, httperror.NotFound("organization not found")) {
			return
		}
		allowed, err := g.ssoAllowed(ctx, org, member, caller.Session)
		if failed(c, err, errSSORequired) {
			return
		}
		if !allowed {
			deny(c, errSSORequired)
			return
		}
		within, err := g.sessionWithinLimits(ctx, org, caller.Session)
		if err != nil {
			httperror.Handle(c, err, nil)
			return
		}
		if !within {
			deny(c, errSessionExpired)
			return
		}
		refusal, err := g.signInAllowed(ctx, org, member, caller.Session)
		if err != nil {
			httperror.Handle(c, err, nil)
			return
		}
		if refusal != nil {
			deny(c, refusal)
			return
		}
		if org.Status == orgStatusClosed && !slices.Contains([]string{http.MethodGet, http.MethodHead, http.MethodOptions}, c.Request.Method) {
			deny(c, httperror.Conflict("this organization is closed and cannot be changed"))
			return
		}
		c.Set(orgKey{}, OrgCaller{Organization: org, Member: member})
		c.Next()
	}
}

// Role lets a member request through only if the caller's seat is at least as powerful as the given role.
func (g *Guards) Role(role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		org, ok := Org(c)
		if !ok || !RoleAtLeast(org.Member.Role, role) {
			deny(c, errNotAllowed)
			return
		}
		c.Next()
	}
}

// OrgApp loads the app named in the URL and makes sure it belongs to the caller's organization.
func (g *Guards) OrgApp() gin.HandlerFunc {
	return func(c *gin.Context) {
		org, ok := Org(c)
		if !ok {
			deny(c, errDenied)
			return
		}
		app, ok := g.appByPublicID(c)
		if !ok {
			return
		}
		if app.OrganizationID != org.Organization.ID {
			deny(c, httperror.NotFound("app not found"))
			return
		}
		c.Set(appKey{}, app)
		c.Next()
	}
}

// APIKey lets a request through only if it carries a live API key that may be used from where the request came and whose agent, if it has one, may use the REST API.
func (g *Guards) APIKey() gin.HandlerFunc {
	return func(c *gin.Context) {
		req, ok := apikey.FromHTTP(c.Request, c.ClientIP())
		if !ok {
			deny(c, errDenied)
			return
		}
		g.admitKey(c, req, false, (*gin.Context).Next, deny)
	}
}

// TokenResolver turns a token issued by another sign-in for the MCP endpoint into the API key token it stands for.
type TokenResolver interface {
	Owns(token string) bool
	KeyToken(ctx context.Context, token string) (keyToken string, ok bool, err error)
}

// MCP lets a request through with a live API key whose agent, if it has one, may use MCP, or with a token the resolver owns and turns into one, adds a WWW-Authenticate challenge naming the resource metadata to every 401, and remembers each token it let in for MCPRateLimit.
func (g *Guards) MCP(tokens TokenResolver, metadataURL string) gin.HandlerFunc {
	challenge := `Bearer resource_metadata="` + metadataURL + `"`
	return func(c *gin.Context) {
		req, ok := apikey.FromHTTP(c.Request, c.ClientIP())
		digest := tokenDigest(req.Token)
		refuse := func(c *gin.Context, he *httperror.Error) {
			g.known.drop(digest)
			if he.Status == http.StatusUnauthorized {
				value := challenge
				if ok {
					value += `, error="invalid_token"`
				}
				c.Header("WWW-Authenticate", value)
			}
			deny(c, he)
		}
		if !ok {
			refuse(c, errDenied)
			return
		}
		if tokens != nil && tokens.Owns(req.Token) {
			keyToken, found, err := tokens.KeyToken(c.Request.Context(), req.Token)
			if err != nil {
				httperror.Handle(c, err, nil)
				return
			}
			if !found {
				refuse(c, errDenied)
				return
			}
			req.Token = keyToken
		}
		g.admitKey(c, req, true, func(c *gin.Context) {
			g.known.add(digest)
			c.Next()
		}, refuse)
	}
}

// admitKey checks the API key of a request and that its agent may use this channel (MCP when mcp is set, the REST API otherwise), answers a refusal with refuse, and otherwise saves the key's caller and app on the request and carries on with next.
func (g *Guards) admitKey(c *gin.Context, req apikey.Request, mcp bool, next func(*gin.Context), refuse func(*gin.Context, *httperror.Error)) {
	app, key, err := g.VerifyKey(c.Request.Context(), req)
	if he := apikey.Refusal(err); he != nil {
		refuse(c, he)
		return
	}
	if err != nil {
		httperror.Handle(c, err, nil)
		return
	}
	if !key.AllowsChannel(mcp) {
		refuse(c, errChannelDenied)
		return
	}
	caller := KeyCaller{App: app, Key: key, Token: req.Token, Method: c.Request.Method, Path: c.FullPath()}
	c.Request = c.Request.WithContext(WithKey(c.Request.Context(), caller))
	c.Set(appKey{}, app)
	next(c)
}

// VerifyKey checks an API key the way the APIKey guard does, records a refusal for where the request came from, and returns the key's app and the key.
func (g *Guards) VerifyKey(ctx context.Context, req apikey.Request) (model.App, model.APIKey, error) {
	var app model.App
	key, err := g.keys.Verify(ctx, req, &app)
	if reason, ok := apikey.AccessReason(err); ok {
		g.shield.Denied(ctx, reason, apikey.AuditTarget, key.KeyID)
	}
	return app, key, err
}

// Scope lets an API key request through only if the key was given the named permission.
func (g *Guards) Scope(scope string) gin.HandlerFunc {
	return keyCheck(func(ctx context.Context) *httperror.Error { return RequireScope(ctx, scope) })
}

// keyCheck turns a check of the request's API key into a guard that stops the request when the check fails.
func keyCheck(check func(context.Context) *httperror.Error) gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := check(c.Request.Context()); err != nil {
			deny(c, err)
			return
		}
		c.Next()
	}
}

// RequireScope returns a forbidden error unless the request's API key was given the named permission.
func RequireScope(ctx context.Context, scope string) *httperror.Error {
	caller, ok := KeyFromContext(ctx)
	if !ok || !apikey.HasScope(caller.Key, scope) {
		return httperror.Forbidden("this key lacks the " + scope + " scope")
	}
	return nil
}

// SecretKey lets an API key request through only if the key is a server secret key or an agent credential.
func (g *Guards) SecretKey() gin.HandlerFunc {
	return keyCheck(RequireSecret)
}

// RequireSecret returns a forbidden error unless the request's API key is a server secret key or an agent credential.
func RequireSecret(ctx context.Context) *httperror.Error {
	caller, ok := KeyFromContext(ctx)
	if !ok || caller.Key.Kind == apikey.KindPublishable {
		return httperror.Forbidden("a secret key is required")
	}
	return nil
}

// ServerSecretKey lets an API key request through only if the key is a live secret server key: agent, publishable and test keys are refused, as every settings write needs.
func (g *Guards) ServerSecretKey() gin.HandlerFunc {
	return keyCheck(RequireServerSecret)
}

// LiveKey lets an API key request through only if the key is a live key; test keys may read but never change anything.
func (g *Guards) LiveKey() gin.HandlerFunc {
	return keyCheck(RequireLiveKey)
}

// KeyRead returns the checks an API key read of the everyday app settings needs: a secret key with the scope.
func (g *Guards) KeyRead(scope string) []gin.HandlerFunc {
	return []gin.HandlerFunc{g.SecretKey(), g.Scope(scope)}
}

// KeyWrite returns the checks an API key change of the everyday app settings needs: a live secret server key with the scope, and a retry key.
func (g *Guards) KeyWrite(scope string) []gin.HandlerFunc {
	return []gin.HandlerFunc{g.ServerSecretKey(), g.Scope(scope), g.KeyIdempotency()}
}

// SecretWrite returns the checks an API key write that agents may also make needs: a live secret or agent key with the scope, and a retry key.
func (g *Guards) SecretWrite(scope string) []gin.HandlerFunc {
	return []gin.HandlerFunc{g.SecretKey(), g.LiveKey(), g.Scope(scope), g.KeyIdempotency()}
}

// RequireServerSecret returns a forbidden error unless the request's API key is a live secret key that no agent holds.
func RequireServerSecret(ctx context.Context) *httperror.Error {
	caller, ok := KeyFromContext(ctx)
	if !ok || caller.Key.Kind != apikey.KindSecret || caller.Key.AgentID != nil {
		return httperror.New(http.StatusForbidden, CodeServerKeyRequired, "a secret server key is required; agent and publishable keys cannot change settings")
	}
	return RequireLiveKey(ctx)
}

// RequireLiveKey returns a 403 test_key_read_only error unless the request's API key is a live key.
func RequireLiveKey(ctx context.Context) *httperror.Error {
	caller, _ := KeyFromContext(ctx)
	return apikey.RequireLive(caller.Key.KeyID)
}

// appByPublicID loads the app named in the URL and answers not found when it does not exist.
func (g *Guards) appByPublicID(c *gin.Context) (model.App, bool) {
	publicID, err := uuid.Parse(c.Param(AppParam))
	if err != nil {
		deny(c, httperror.NotFound("app not found"))
		return model.App{}, false
	}
	return g.loadApp(c, "public_id = ?", publicID)
}

// appByAnyID loads the app named in the URL by its number, or by its public id when the value is not a number.
func (g *Guards) appByAnyID(c *gin.Context) (model.App, bool) {
	appID, err := strconv.Atoi(c.Param(AppParam))
	if err != nil {
		return g.appByPublicID(c)
	}
	return g.loadApp(c, "app_id = ?", appID)
}

// loadApp loads the one app matching the condition and answers not found when there is none.
func (g *Guards) loadApp(c *gin.Context, where string, arg any) (model.App, bool) {
	var app model.App
	err := g.db.NewSelect().Model(&app).Where(where, arg).Scan(c.Request.Context())
	if failed(c, err, httperror.NotFound("app not found")) {
		return model.App{}, false
	}
	return app, true
}

// failed answers the request when a lookup failed: the given error if nothing was found, a server error otherwise.
func failed(c *gin.Context, err error, notFound *httperror.Error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sql.ErrNoRows) {
		deny(c, notFound)
		return true
	}
	httperror.Handle(c, err, nil)
	return true
}

// deny stops the request with the given error.
func deny(c *gin.Context, he *httperror.Error) {
	httperror.Write(c, he)
}
