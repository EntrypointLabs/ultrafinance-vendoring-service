// Package main starts the vendoring service. With "migrate" it loads only the server and database settings and applies
// pending migrations under the migration lock. Otherwise it loads every setting, builds the keys, sealer, identity
// provider, guards, web server and routes, starts the background workers and serves until a stop signal, then lets
// running requests finish within the shutdown timeout and waits for every worker.
// @title UltraFinance Vendoring Service API
// @version 1.0
// @description Businesses, their apps, keys, customers and copy trading, plus the platform staff admin API. Console routes under /console/v1 take a console session token, API routes under /v1 take an API key, admin routes under /admin/v1 take a staff JWT and internal routes under /internal/v1 take a service JWT, all as "Bearer <token>" in the Authorization header.
// @BasePath /
// @securityDefinitions.apikey SessionAuth
// @in header
// @name Authorization
// @description Console session token: "Bearer ufs_...".
// @securityDefinitions.apikey APIKeyAuth
// @in header
// @name Authorization
// @description API key: "Bearer <key_id>.<secret>" for secret and agent keys, "Bearer <key_id>" for publishable keys.
// @securityDefinitions.apikey StaffAuth
// @in header
// @name Authorization
// @description Platform staff JWT: "Bearer <token>", the Stytch staff project's session JWT in production.
// @securityDefinitions.apikey ServiceAuth
// @in header
// @name Authorization
// @description Service JWT: "Bearer <token>".
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/counter"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/filestore"
	"github.com/EntrypointLabs/ultrafinance-kit/idempotency"
	"github.com/EntrypointLabs/ultrafinance-kit/logger"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/EntrypointLabs/ultrafinance-kit/pqtls"
	"github.com/EntrypointLabs/ultrafinance-kit/redis"
	"github.com/gin-gonic/gin"
	"github.com/uptrace/bun/migrate"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/docs"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/apilog"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/application"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/businesscheck"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/copytrading"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/customer"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/dashboard"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/eventsample"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/identity"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/marketpolicy"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/marketsync"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/notice"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/oauth"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/organization"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/platform"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/predictions"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/referral"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/trading"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/walletapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/webhook"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/migrations"
)

// These are the wallet service scopes this service's tokens hold for reads and for writes.
const (
	walletScopeRead  = "wallet:read"
	walletScopeWrite = "wallet:write"
)

// migrateCommand is the argument that applies database migrations instead of serving requests.
const migrateCommand = "migrate"

// main loads settings, sets up logging, runs the chosen command and exits with an error code if it fails.
func main() {
	migrating := len(os.Args) > 1 && os.Args[1] == migrateCommand
	load := config.Load
	if migrating {
		load = config.LoadDatabase
	}
	cfg, err := load()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	log, err := logger.New(logger.Config{
		Level:   cfg.Server.LogLevel,
		Format:  cfg.Server.LogFormat,
		Service: cfg.Server.ServiceName,
		Version: cfg.Server.ServiceVersion,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, fmt.Errorf("logger: %w", err))
		os.Exit(1)
	}
	zap.ReplaceGlobals(log)
	err = run(cfg, log, migrating)
	if err != nil {
		log.Error("vendoring service stopped", zap.Error(err))
	}
	if syncErr := log.Sync(); syncErr != nil && !errors.Is(syncErr, syscall.EINVAL) && !errors.Is(syncErr, syscall.ENOTTY) {
		fmt.Fprintln(os.Stderr, fmt.Errorf("logger sync: %w", syncErr))
	}
	if err != nil {
		os.Exit(1)
	}
}

// run connects to the database and then either applies migrations or serves the HTTP API.
func run(cfg config.Config, log *zap.Logger, migrating bool) (err error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var opts []postgres.Option
	if cfg.Postgres.LogSQL {
		opts = append(opts, postgres.WithQueryLogger(log))
	}
	db, err := postgres.New(ctx, cfg.Postgres.Kit(cfg.Server.ServiceName), opts...)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("postgres: close: %w", closeErr))
		}
	}()
	if migrating {
		return applyMigrations(ctx, db, log)
	}
	return serve(ctx, cfg, db, log)
}

// applyMigrations runs every migration that has not been applied yet, one replica at a time.
func applyMigrations(ctx context.Context, db *postgres.DB, log *zap.Logger) error {
	list, err := migrations.New()
	if err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	group, err := postgres.Migrate(ctx, db.DB, "vendoring:migrate", migrate.NewMigrator(db.DB, list), nil)
	if err != nil {
		return err
	}
	log.Info("migrations applied", zap.Stringer("group", group))
	return nil
}

// modules returns every part of the service that adds routes, with the market sync and market policy routes working through sync and policy, the console's wallet and routing routes through up and the MCP sign-in through signIn.
func modules(sync *marketsync.Syncer, policy *marketpolicy.Worker, up upstreams, signIn *oauth.Service) []httpapi.Module {
	tools := []func(httpapi.Deps) []mcp.Tool{application.Tools, credential.Tools, customer.Tools(up.walletRead), referral.Tools, copytrading.Tools, trading.Tools(up.trading, up.channel)}
	return []httpapi.Module{
		identity.Register,
		organization.Register,
		businesscheck.Register,
		application.Register,
		application.RegisterClose(up.walletRead),
		credential.Register(up.routing, eventsample.New(up.walletRead)),
		customer.Register(up.walletRead),
		copytrading.Register(up.walletRead),
		referral.Register,
		apilog.Register,
		platform.Register,
		marketsync.Register(sync),
		marketpolicy.Register(policy),
		walletapi.Register(up.walletRead, up.walletWrite),
		dashboard.Register(up.walletRead),
		predictions.Register(up.routing),
		mcp.Register(tools...),
		oauth.Register(signIn, tools...),
	}
}

// mcpProtocolHeader is the header browser-based MCP clients send when they read the sign-in metadata.
const mcpProtocolHeader = "MCP-Protocol-Version"

// corsResolver lets any website call the public OAuth endpoints from a browser, and otherwise asks the given check.
func corsResolver(next func(*gin.Context, string) bool) func(*gin.Context, string) bool {
	return func(c *gin.Context, origin string) bool {
		return oauth.BrowserOpen(c.Request.URL.Path) || next(c, origin)
	}
}

// newMarketSync checks the sync venues, then builds this service's token signer when a key is set and the market syncer, which is off without ROUTING_URL.
func newMarketSync(cfg config.Config, db *postgres.DB, log *zap.Logger) (*auth.Signer, *marketsync.Syncer, error) {
	var tokens *auth.Signer
	if cfg.Auth.SigningKey != "" {
		var err error
		if tokens, err = auth.NewSigner(cfg.Server.ServiceName, cfg.Auth.SigningKey, cfg.Auth.SigningKeyID); err != nil {
			return nil, nil, err
		}
	}
	if err := marketsync.CheckVenues(cfg.Sync.Venues); err != nil {
		return nil, nil, err
	}
	var fetch marketsync.Fetcher
	if cfg.Sync.Enabled() {
		fetch = marketsync.NewClient(cfg.Sync.RoutingURL, &http.Client{Transport: auth.Transport(tokens, cfg.Sync.RoutingAudience, nil)})
	}
	syncer := marketsync.New(db.DB, fetch, marketsync.Config{
		Venues:        cfg.Sync.Venues,
		Interval:      cfg.Sync.Interval,
		Timeout:       cfg.Sync.Timeout,
		DelistAfter:   cfg.Sync.DelistAfter,
		MaxDelistPct:  cfg.Sync.MaxDelistPct,
		StaleAfter:    cfg.Sync.StaleAfter,
		BulkThreshold: cfg.Policy.BulkThreshold,
	}, log)
	return tokens, syncer, nil
}

// upstreams holds the clients the console routes call the wallet and routing services with, the one the MCP trading tools call routing with and the token those calls carry to say they came through MCP.
type upstreams struct {
	walletRead  *upstream.Client
	walletWrite *upstream.Client
	routing     *upstream.Client
	trading     *upstream.Client
	channel     func() (string, error)
}

// newUpstreams builds the wallet and routing clients, each carrying this service's own service token, plus the MCP trading client, which carries the caller's own key instead and, when this service can sign tokens, a routing token marking the call as MCP; a service without an address gets a client that answers 503.
func newUpstreams(cfg config.Config, tokens *auth.Signer) upstreams {
	client := func(name, baseURL, audience string, scopes ...string) *upstream.Client {
		if baseURL == "" {
			return upstream.New(name, "", nil)
		}
		return upstream.New(name, baseURL, &http.Client{Transport: auth.Transport(tokens, audience, nil, scopes...)})
	}
	var channel func() (string, error)
	if tokens != nil {
		channel = func() (string, error) { return tokens.ServiceToken(cfg.Sync.RoutingAudience) }
	}
	return upstreams{
		walletRead:  client("wallet", cfg.Wallet.URL, cfg.Wallet.Audience, walletScopeRead),
		walletWrite: client("wallet", cfg.Wallet.URL, cfg.Wallet.Audience, walletScopeRead, walletScopeWrite),
		routing:     client("routing", cfg.Sync.RoutingURL, cfg.Sync.RoutingAudience),
		trading:     upstream.Forwarding("routing", cfg.MCP.RoutingURL, &http.Client{}),
		channel:     channel,
	}
}

// newCopyEngine builds the copy engine with clients that keep the wallet's and routing's exact status and code, each carrying this service's own service token; without both addresses and a signing key it does nothing.
func newCopyEngine(cfg config.Config, db *postgres.DB, tokens *auth.Signer, log *zap.Logger) *copytrading.Engine {
	client := func(name, baseURL, audience string, scopes ...string) *upstream.Client {
		if baseURL == "" || tokens == nil {
			return upstream.Forwarding(name, "", nil)
		}
		return upstream.Forwarding(name, baseURL, &http.Client{Transport: auth.Transport(tokens, audience, nil, scopes...)})
	}
	return copytrading.NewEngine(db.DB,
		client("wallet", cfg.Wallet.URL, cfg.Wallet.Audience, walletScopeRead),
		client("wallet", cfg.Wallet.URL, cfg.Wallet.Audience, walletScopeRead, walletScopeWrite),
		client("routing", cfg.Sync.RoutingURL, cfg.Sync.RoutingAudience),
		copytrading.EngineConfig{Every: cfg.Copy.Every, Lease: cfg.Copy.Lease, Overlap: cfg.Copy.Overlap, OutcomeWindow: cfg.Copy.OutcomeWindow, StatsEvery: cfg.Copy.StatsEvery},
		log)
}

// newMarketPolicy builds the worker that applies app policies to new markets and has the syncer check recent markets again after every sync.
func newMarketPolicy(cfg config.Config, db *postgres.DB, syncer *marketsync.Syncer, log *zap.Logger) *marketpolicy.Worker {
	policy := marketpolicy.New(db.DB, marketpolicy.Config{
		WatchDays:        cfg.Policy.WatchDays,
		MaxNotifyPerHour: cfg.Policy.MaxNotifyPerHour,
		DigestTop:        cfg.Policy.DigestTop,
		MaxAttempts:      cfg.Policy.MaxAttempts,
		Interval:         cfg.Policy.Interval,
		StaleAfter:       cfg.Policy.StaleAfter,
	}, log)
	syncer.AfterSync(policy.Reevaluate)
	return policy
}

// sharedStores holds where retry keys, counted sign-in tries, rate limit allowances and failed sign-ins are kept.
type sharedStores struct {
	retries  middleware.IdempotencyStore
	attempts middleware.IdempotencyStore
	limits   *counter.Store
	close    func() error
}

// newSharedStores keeps retry keys and counted sign-in tries in Postgres, and rate limits and lockouts on the business
// Redis with Postgres answering whenever Redis is down; without REDIS_BUSINESS_ADDRS they are counted in Postgres alone, which production refuses.
func newSharedStores(ctx context.Context, cfg config.Config, db *postgres.DB, log *zap.Logger) (sharedStores, error) {
	mac := secret.MAC([]byte(cfg.Secrets.SealKey), "idempotency")
	stores := sharedStores{
		retries:  idempotency.NewKeys(db.DB, cfg.Server.IdempotencyLock, mac, nil, 0, idempotency.WithNamespace(cfg.Server.ServiceName)),
		attempts: idempotency.NewKeys(db.DB, 0, mac, nil, 0, idempotency.WithNamespace(cfg.Server.ServiceName+":attempts")),
		close:    func() error { return nil },
	}
	for _, warning := range cfg.Redis.Warnings {
		log.Warn(warning)
	}
	if len(cfg.Redis.Addrs) == 0 {
		if cfg.Server.AppEnv == config.EnvProduction {
			return sharedStores{}, errors.New("REDIS_BUSINESS_ADDRS must be set when APP_ENV is production: rate limits and lockouts belong on the business Redis")
		}
		log.Warn("REDIS_BUSINESS_ADDRS not set: rate limits and lockouts are counted in Postgres alone")
		stores.limits = counter.New(nil, db.DB, cfg.Server.ServiceName+":", log)
		return stores, nil
	}
	client, err := redis.New(ctx, redis.Config{
		Addrs:     cfg.Redis.Addrs,
		Username:  cfg.Redis.Username,
		Password:  cfg.Redis.Password,
		DB:        cfg.Redis.DB,
		TLS:       cfg.Redis.TLS,
		Namespace: cfg.Server.ServiceName,
	})
	if err != nil {
		return sharedStores{}, err
	}
	stores.limits = counter.New(client.Raw(), db.DB, cfg.Server.ServiceName+":", log)
	stores.close = client.Close
	return stores, nil
}

// newIdentityProvider returns the Stytch provider when its keys are set, otherwise one that refuses every call.
func newIdentityProvider(cfg config.Stytch, log *zap.Logger) (idp.Provider, error) {
	if !cfg.Enabled() {
		log.Warn("STYTCH_PROJECT_ID not set: email, Google and single sign-on are switched off and answer 503")
		return idp.Disabled(), nil
	}
	return idp.NewStytch(idp.StytchConfig{
		ProjectID:         cfg.ProjectID,
		Secret:            cfg.Secret,
		PublicToken:       cfg.PublicToken,
		Env:               cfg.Env,
		GoogleRedirectURL: cfg.GoogleRedirectURL,
		SSORedirectURL:    cfg.SSORedirectURL,
	}, log)
}

// newMailer returns the email sender for account, owner and admin notices and invites, logging the addresses it sends from; production refuses to start without RESEND_API_KEY, elsewhere the rows wait for it.
func newMailer(appEnv string, log *zap.Logger) (*email.Mailer, error) {
	settings := email.EnvFromOS()
	if strings.TrimSpace(settings.ResendAPIKey) == "" {
		if appEnv == config.EnvProduction {
			return nil, errors.New("RESEND_API_KEY must be set when APP_ENV is production")
		}
		log.Warn("RESEND_API_KEY not set: account, owner, admin and invite emails are not sent and retry until they give up")
		return settings.Mailer()
	}
	brand := settings.Config()
	log.Info("emails are sent through Resend", zap.String("from", brand.From), zap.String("security_from", brand.SecurityFrom),
		zap.String("reply_to", brand.ReplyTo), zap.String("app_url", brand.AppURL), zap.String("asset_url", brand.AssetURL))
	return settings.Mailer()
}

// serve builds the guards and every module, serves requests and shuts down cleanly on a stop signal.
func serve(ctx context.Context, cfg config.Config, db *postgres.DB, log *zap.Logger) (err error) {
	fetcher, err := auth.NewJWKSFetcher(cfg.Auth.Issuers()...)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := fetcher.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("auth: closing jwks fetcher: %w", closeErr))
		}
	}()
	if err := fetcher.FetchOnStartup(ctx); err != nil {
		return err
	}
	if pending := fetcher.Pending(); len(pending) > 0 {
		log.Warn("service signing keys not reachable yet; they load on first use", zap.Strings("jwks", pending))
	}
	go pqtls.Report(ctx, log, fetcher.Upstreams())
	verifier := auth.NewVerifier(fetcher, auth.WithClockSkew(cfg.Auth.ClockSkew), auth.WithLogger(log))

	sealer, err := secret.NewLocalSealer(cfg.Secrets.SealKey)
	if err != nil {
		return err
	}
	if err := platform.Bootstrap(ctx, db.DB, cfg.Bootstrap); err != nil {
		return err
	}

	stores, err := newSharedStores(ctx, cfg, db, log)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := stores.close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("redis: close: %w", closeErr))
		}
	}()

	gin.SetMode(cfg.Server.GinMode)
	engine, err := httpapi.NewEngine(log, httpapi.EngineConfig{
		TrustedProxies: cfg.Server.TrustedProxies,
		GzipThreshold:  cfg.Server.GzipThreshold,
		CORS: middleware.CORSConfig{
			AllowedOrigins: cfg.Server.CORSAllowedOrigins,
			AllowedHeaders: append(slices.Clone(middleware.DefaultCORSHeaders), mcpProtocolHeader),
			Resolve:        corsResolver(apikey.NewOrigins(db.DB, cfg.Server.CORSBusinessRefresh).Allowed),
		},
	})
	if err != nil {
		return err
	}
	guards := authn.NewGuards(db.DB, verifier, authn.Config{
		Audience:       cfg.Auth.Audience,
		StaffIssuer:    cfg.Auth.StaffIssuer,
		MFAWindow:      cfg.Console.MFAWindow,
		SessionTTL:     cfg.Console.SessionTTL,
		LastUsedEvery:  cfg.Secrets.APIKeyLastUsed,
		RateLimitRPS:   cfg.Server.RateLimitRPS,
		RateLimitBurst: cfg.Server.RateLimitBurst,
		IdempotencyTTL: cfg.Server.IdempotencyTTL,
		KeyStore:       stores.retries,
		AppStore:       idempotency.New(db.DB, cfg.Server.IdempotencyLock, secret.MAC([]byte(cfg.Secrets.SealKey), "idempotency"), authn.IdempotencyCaller),
		AttemptStore:   stores.attempts,
		RateStore:      stores.limits,
		FailureStore:   stores.limits,
		Abuse:          cfg.Abuse,
		Log:            log,
	})
	provider, err := newIdentityProvider(cfg.Stytch, log)
	if err != nil {
		return err
	}
	recorder := apilog.NewRecorder(db.DB, log, apilog.DefaultQueue)
	pruner := apilog.NewPruner(db.DB, log, apilog.RetentionConfig{Keep: cfg.APILog.Retention, Batch: cfg.APILog.DeleteBatch})
	tokens, syncer, err := newMarketSync(cfg, db, log)
	if err != nil {
		return err
	}
	policy := newMarketPolicy(cfg, db, syncer, log)
	copier := newCopyEngine(cfg, db, tokens, log)
	signIn := oauth.NewService(db.DB, sealer, credential.NewService(db.DB, sealer, cfg.Secrets.WebhookSecretGrace), cfg.MCP, log)
	deps := httpapi.Deps{DB: db, Log: log, Sealer: sealer, Cfg: cfg, Errors: httpapi.NewErrorMapper(), IDP: provider, APIHooks: []gin.HandlerFunc{recorder.Middleware()}, Degraded: []func(context.Context) bool{syncer.Degraded, policy.Degraded}, MCPTokens: signIn}
	if cfg.Documents.Enabled() {
		if deps.Documents, err = filestore.NewS3PrivateStore(ctx, cfg.Documents.Kit()); err != nil {
			return fmt.Errorf("documents store: %w", err)
		}
	}
	if tokens != nil {
		deps.JWKS = tokens.JWKSHandler()
	}
	httpapi.Register(engine, deps, guards, docs.SwaggerInfo.ReadDoc(), modules(syncer, policy, newUpstreams(cfg, tokens), signIn)...)

	mailer, err := newMailer(cfg.Server.AppEnv, log)
	if err != nil {
		return err
	}
	dispatcher := webhook.New(db.DB, sealer, mailer, log, webhook.Config{
		Batch:        cfg.Webhooks.Batch,
		Lease:        cfg.Webhooks.Lease,
		Interval:     cfg.Webhooks.Interval,
		Timeout:      cfg.Webhooks.Timeout,
		MaxAttempts:  cfg.Webhooks.MaxAttempts,
		DisableAfter: cfg.Webhooks.DisableAfter,
		KeepTopics:   cfg.Webhooks.KeepTopics,
	})
	invites := organization.NewInviteMailer(db.DB, sealer, mailer, log, cfg.Console.InviteURL)
	notices := notice.NewMailer(db.DB, mailer, log)
	workerCtx, stopWorkers := context.WithCancel(ctx)
	workers := make(chan struct{})
	logWriter := make(chan struct{})
	marketSync := make(chan struct{})
	marketPurge := make(chan struct{})
	marketPolicy := make(chan struct{})
	logRetention := make(chan struct{})
	inviteEmails := make(chan struct{})
	consoleEmails := make(chan struct{})
	copyEngine := make(chan struct{})
	go func() {
		defer close(workers)
		dispatcher.Run(workerCtx)
	}()
	go func() {
		defer close(logWriter)
		recorder.Run(workerCtx)
	}()
	go func() {
		defer close(marketSync)
		syncer.Run(workerCtx)
	}()
	go func() {
		defer close(marketPurge)
		syncer.RunPurge(workerCtx)
	}()
	go func() {
		defer close(marketPolicy)
		policy.Run(workerCtx)
	}()
	go func() {
		defer close(logRetention)
		pruner.Run(workerCtx)
	}()
	go func() {
		defer close(inviteEmails)
		invites.Run(workerCtx)
	}()
	go func() {
		defer close(consoleEmails)
		notices.Run(workerCtx)
	}()
	go func() {
		defer close(copyEngine)
		copier.Run(workerCtx)
	}()
	defer func() {
		stopWorkers()
		<-workers
		<-logWriter
		<-marketSync
		<-marketPurge
		<-marketPolicy
		<-logRetention
		<-inviteEmails
		<-consoleEmails
		<-copyEngine
	}()

	srv := &http.Server{
		Addr:              cfg.Server.HTTPAddr,
		Handler:           engine,
		ReadTimeout:       cfg.Server.ReadTimeout,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
		WriteTimeout:      cfg.Server.HTTPWriteTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("vendoring service listening", zap.String("addr", srv.Addr))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
