// Package config reads the settings from environment variables into one struct per section, by each field's env tag and
// default. Every section with a Validate method then checks itself and the first with problems stops startup.
// LoadDatabase reads only the server and database sections, for migrations. The business Redis is read from
// REDIS_BUSINESS_*, with the old REDIS_* names still accepted and warned about.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/abuse"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/filestore"
	"github.com/EntrypointLabs/ultrafinance-kit/logger"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	kitredis "github.com/EntrypointLabs/ultrafinance-kit/redis"
	"github.com/caarlos0/env/v11"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap/zapcore"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
)

// These are the deployments APP_ENV may name; production is the only one that refuses to start without an email key.
const (
	EnvDevelopment = "development"
	EnvSandbox     = "sandbox"
	EnvProduction  = "production"
)

// maxCORSBusinessRefresh is the longest a replica may keep its list of business websites before reading it again.
const maxCORSBusinessRefresh = 30 * time.Second

// Server holds the HTTP server, logging, limits and timeouts read from the environment.
type Server struct {
	HTTPAddr            string        `env:"HTTP_ADDR" envDefault:":8081"`
	LogLevel            zapcore.Level `env:"LOG_LEVEL" envDefault:"info"`
	LogFormat           logger.Format `env:"LOG_FORMAT" envDefault:"json"`
	ServiceName         string        `env:"SERVICE_NAME" envDefault:"ultrafinance-vendoring-service"`
	ServiceVersion      string        `env:"SERVICE_VERSION" envDefault:"dev"`
	AppEnv              string        `env:"APP_ENV" envDefault:"development"`
	GinMode             string        `env:"GIN_MODE" envDefault:"release"`
	TrustedProxies      []string      `env:"TRUSTED_PROXIES" envSeparator:","`
	CORSAllowedOrigins  []string      `env:"CORS_ALLOWED_ORIGINS" envSeparator:","`
	CORSBusinessRefresh time.Duration `env:"CORS_BUSINESS_REFRESH" envDefault:"30s"`
	RateLimitRPS        float64       `env:"RATE_LIMIT_RPS" envDefault:"20"`
	RateLimitBurst      int           `env:"RATE_LIMIT_BURST" envDefault:"40"`
	RequestTimeout      time.Duration `env:"REQUEST_TIMEOUT" envDefault:"30s"`
	ReadTimeout         time.Duration `env:"READ_TIMEOUT" envDefault:"15s"`
	ReadHeaderTimeout   time.Duration `env:"READ_HEADER_TIMEOUT" envDefault:"10s"`
	HTTPWriteTimeout    time.Duration `env:"HTTP_WRITE_TIMEOUT" envDefault:"40s"`
	IdleTimeout         time.Duration `env:"IDLE_TIMEOUT" envDefault:"120s"`
	MaxHeaderBytes      int           `env:"MAX_HEADER_BYTES" envDefault:"65536"`
	MaxBodyBytes        int64         `env:"MAX_BODY_BYTES" envDefault:"1048576"`
	GzipThreshold       int           `env:"GZIP_THRESHOLD_BYTES" envDefault:"5120"`
	ShutdownTimeout     time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"45s"`
	IdempotencyTTL      time.Duration `env:"IDEMPOTENCY_TTL" envDefault:"24h"`
	IdempotencyLock     time.Duration `env:"IDEMPOTENCY_LOCK" envDefault:"60s"`
}

// Postgres holds the database connection settings read from the environment.
type Postgres struct {
	Host     string `env:"POSTGRES_HOST,required,notEmpty"`
	Port     string `env:"POSTGRES_PORT" envDefault:"5432"`
	User     string `env:"POSTGRES_USER,required,notEmpty"`
	Password string `env:"POSTGRES_PASSWORD"`
	Database string `env:"POSTGRES_DB,required,notEmpty"`
	SSLMode  string `env:"POSTGRES_SSLMODE" envDefault:"require"`
	MaxOpen  int    `env:"POSTGRES_MAX_OPEN_CONNS" envDefault:"25"`
	MaxIdle  int    `env:"POSTGRES_MAX_IDLE_CONNS" envDefault:"10"`
	LogSQL   bool   `env:"POSTGRES_LOG_QUERIES" envDefault:"false"`
}

// Redis holds the business Redis (REDIS_BUSINESS_*) that rate limits and lockouts are counted on first, and a warning for each old REDIS_* name used; without it they are counted in Postgres alone, which production refuses.
type Redis struct {
	Addrs    []string `env:"ADDRS" envSeparator:","`
	Username string   `env:"USERNAME"`
	Password string   `env:"PASSWORD"`
	DB       int      `env:"DB" envDefault:"0"`
	TLS      bool     `env:"TLS" envDefault:"false"`
	Warnings []string
}

// loadRedis reads the business Redis from REDIS_BUSINESS_*, taking an old REDIS_* name only when its new name is
// unset and refusing the two set to different values.
func loadRedis() (Redis, error) {
	params, err := env.GetFieldParams(&Redis{})
	if err != nil {
		return Redis{}, fmt.Errorf("config: %w", err)
	}
	names := make([]string, len(params))
	for i, p := range params {
		names[i] = p.Key
	}
	environ, warnings, err := kitredis.BusinessEnv(env.ToMap(os.Environ()), names)
	if err != nil {
		return Redis{}, fmt.Errorf("config: %w", err)
	}
	r := Redis{Warnings: warnings}
	if err := env.ParseWithOptions(&r, env.Options{Prefix: kitredis.BusinessEnvPrefix, Environment: environ}); err != nil {
		return Redis{}, fmt.Errorf("config: %w", err)
	}
	return r, nil
}

// Auth holds the token issuers accepted for staff and services, and the key this service signs its own service tokens with.
type Auth struct {
	Audience        string            `env:"AUTH_AUDIENCE" envDefault:"ultrafinance-vendoring-service"`
	StaffIssuer     string            `env:"AUTH_STAFF_ISSUER,required,notEmpty"`
	StaffJWKSURL    string            `env:"AUTH_STAFF_JWKS_URL,required,notEmpty"`
	StaffAlgorithms []string          `env:"AUTH_STAFF_ALGORITHMS" envSeparator:"," envDefault:"EdDSA,ES256"`
	StaffAudience   string            `env:"AUTH_STAFF_AUDIENCE"`
	ServiceIssuers  map[string]string `env:"AUTH_SERVICE_ISSUERS" envSeparator:"," envKeyValSeparator:"="`
	ClockSkew       time.Duration     `env:"AUTH_CLOCK_SKEW" envDefault:"30s"`
	SigningKey      string            `env:"AUTH_SIGNING_KEY"`
	SigningKeyID    string            `env:"AUTH_SIGNING_KEY_ID"`
}

// Console holds the settings for console sign-in: sessions, second factor, invites, the invite link and passkeys.
type Console struct {
	SessionTTL      time.Duration `env:"CONSOLE_SESSION_TTL" envDefault:"12h"`
	MFAWindow       time.Duration `env:"CONSOLE_MFA_WINDOW" envDefault:"15m"`
	InviteTTL       time.Duration `env:"CONSOLE_INVITE_TTL" envDefault:"72h"`
	InviteURL       string        `env:"CONSOLE_INVITE_URL" envDefault:"http://localhost:3000/invites/accept"`
	CeremonyTTL     time.Duration `env:"CONSOLE_CEREMONY_TTL" envDefault:"5m"`
	WebAuthnRPID    string        `env:"WEBAUTHN_RP_ID" envDefault:"localhost"`
	WebAuthnRPName  string        `env:"WEBAUTHN_RP_NAME" envDefault:"UltraFinance Console"`
	WebAuthnOrigins []string      `env:"WEBAUTHN_ORIGINS" envSeparator:"," envDefault:"http://localhost:3000"`
	TOTPIssuer      string        `env:"TOTP_ISSUER" envDefault:"UltraFinance"`
	RecoveryCodes   int           `env:"CONSOLE_RECOVERY_CODES" envDefault:"10"`
}

// Stytch holds the keys for the identity provider behind email, Google and single sign-on, and the cap on SSO connections.
type Stytch struct {
	ProjectID          string `env:"STYTCH_PROJECT_ID"`
	Secret             string `env:"STYTCH_SECRET"`
	PublicToken        string `env:"STYTCH_PUBLIC_TOKEN"`
	Env                string `env:"STYTCH_ENV" envDefault:"test"`
	GoogleRedirectURL  string `env:"STYTCH_GOOGLE_REDIRECT_URL"`
	SSORedirectURL     string `env:"STYTCH_SSO_REDIRECT_URL"`
	SSOConnectionLimit int    `env:"SSO_CONNECTION_LIMIT" envDefault:"5"`
}

// Secrets holds the keys used to encrypt stored secrets and to fingerprint customer references.
type Secrets struct {
	SealKey            string           `env:"SECRET_SEAL_KEY,required,notEmpty"`
	CustomerRefKeys    map[int16]string `env:"CUSTOMER_REF_HMAC_KEYS,required,notEmpty" envSeparator:"," envKeyValSeparator:"="`
	CustomerRefVersion int16            `env:"CUSTOMER_REF_HMAC_VERSION" envDefault:"1"`
	APIKeyLastUsed     time.Duration    `env:"API_KEY_LAST_USED_EVERY" envDefault:"1m"`
	WebhookSecretGrace time.Duration    `env:"WEBHOOK_SECRET_ROTATION_GRACE" envDefault:"24h"`
}

// Bootstrap holds the optional first platform admin created at startup so staff can sign in to a new deployment.
type Bootstrap struct {
	AdminID      string `env:"BOOTSTRAP_PLATFORM_ADMIN_ID"`
	AdminSubject string `env:"BOOTSTRAP_PLATFORM_ADMIN_SUBJECT"`
	AdminEmail   string `env:"BOOTSTRAP_PLATFORM_ADMIN_EMAIL"`
	AdminName    string `env:"BOOTSTRAP_PLATFORM_ADMIN_NAME"`
}

// Webhooks holds how the outbox dispatcher claims rows, how long a claim lasts, how often it runs, the request timeout, the attempt limit, failures before an endpoint is turned off and the outbox topics another consumer reads.
type Webhooks struct {
	Batch        int           `env:"WEBHOOK_BATCH" envDefault:"10"`
	Lease        time.Duration `env:"WEBHOOK_LEASE" envDefault:"5m"`
	Interval     time.Duration `env:"WEBHOOK_INTERVAL" envDefault:"2s"`
	Timeout      time.Duration `env:"WEBHOOK_TIMEOUT" envDefault:"10s"`
	MaxAttempts  int           `env:"WEBHOOK_MAX_ATTEMPTS" envDefault:"15"`
	DisableAfter int           `env:"WEBHOOK_DISABLE_AFTER_FAILURES" envDefault:"50"`
	KeepTopics   []string      `env:"OUTBOX_KEEP_TOPICS" envSeparator:","`
}

// MarketSync holds where routing is and how the market catalog sync runs; without ROUTING_URL the sync is off.
type MarketSync struct {
	RoutingURL      string        `env:"ROUTING_URL"`
	RoutingAudience string        `env:"ROUTING_AUDIENCE" envDefault:"ultrafinance-routing-service"`
	Venues          []string      `env:"MARKET_SYNC_VENUES" envSeparator:"," envDefault:"jupiter,phoenix,world,hyperliquid,jupiter_pm"`
	Interval        time.Duration `env:"MARKET_SYNC_INTERVAL" envDefault:"1m"`
	Timeout         time.Duration `env:"MARKET_SYNC_TIMEOUT" envDefault:"15s"`
	DelistAfter     int           `env:"MARKET_SYNC_DELIST_AFTER" envDefault:"3"`
	MaxDelistPct    int           `env:"MARKET_SYNC_MAX_DELIST_PCT" envDefault:"20"`
	StaleAfter      time.Duration `env:"MARKET_SYNC_STALE_AFTER" envDefault:"15m"`
}

// Enabled reports whether ROUTING_URL is set, which switches the market catalog sync on.
func (m *MarketSync) Enabled() bool {
	return m.RoutingURL != ""
}

// Validate checks the routing address and that the sync's counts and times are positive and in range.
func (m *MarketSync) Validate() error {
	var errs []error
	if err := checkServiceURL("ROUTING_URL", m.RoutingURL); err != nil {
		errs = append(errs, err)
	}
	if m.RoutingAudience == "" {
		errs = append(errs, errors.New("ROUTING_AUDIENCE must not be empty"))
	}
	if m.Interval <= 0 || m.Timeout <= 0 || m.StaleAfter <= 0 {
		errs = append(errs, errors.New("MARKET_SYNC_INTERVAL, MARKET_SYNC_TIMEOUT and MARKET_SYNC_STALE_AFTER must be positive"))
	}
	if m.DelistAfter < 1 {
		errs = append(errs, errors.New("MARKET_SYNC_DELIST_AFTER must be at least 1"))
	}
	if m.MaxDelistPct < 0 || m.MaxDelistPct > 100 {
		errs = append(errs, errors.New("MARKET_SYNC_MAX_DELIST_PCT must be between 0 and 100"))
	}
	return errors.Join(errs...)
}

// checkServiceURL accepts an empty address or a plain https one, with http allowed only on localhost.
func checkServiceURL(name, raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return errors.New(name + " must be a plain https URL")
	case u.Scheme != "https" && (u.Scheme != "http" || !slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname())):
		return errors.New(name + " must be https, or http on localhost")
	}
	return nil
}

// Wallet holds where the wallet service is for the console's payout, payout destination and referral reward routes; without WALLET_URL they answer 503.
type Wallet struct {
	URL      string `env:"WALLET_URL"`
	Audience string `env:"WALLET_AUDIENCE" envDefault:"ultrafinance-wallet-service"`
}

// Enabled reports whether WALLET_URL is set.
func (w *Wallet) Enabled() bool {
	return w.URL != ""
}

// Validate checks the wallet address and that the audience is set.
func (w *Wallet) Validate() error {
	var errs []error
	if err := checkServiceURL("WALLET_URL", w.URL); err != nil {
		errs = append(errs, err)
	}
	if w.Audience == "" {
		errs = append(errs, errors.New("WALLET_AUDIENCE must not be empty"))
	}
	return errors.Join(errs...)
}

// Documents holds the private S3 bucket that keeps business check documents; without DOCUMENTS_S3_BUCKET uploads and downloads answer 503.
type Documents struct {
	Bucket          string `env:"DOCUMENTS_S3_BUCKET"`
	Region          string `env:"DOCUMENTS_S3_REGION"`
	Prefix          string `env:"DOCUMENTS_S3_PREFIX" envDefault:"business-checks"`
	Endpoint        string `env:"DOCUMENTS_S3_ENDPOINT"`
	PathStyle       bool   `env:"DOCUMENTS_S3_PATH_STYLE" envDefault:"false"`
	AccessKeyID     string `env:"DOCUMENTS_S3_ACCESS_KEY_ID"`
	SecretAccessKey string `env:"DOCUMENTS_S3_SECRET_ACCESS_KEY"`
}

// Enabled reports whether DOCUMENTS_S3_BUCKET is set.
func (d *Documents) Enabled() bool {
	return d.Bucket != ""
}

// Validate checks that a set bucket comes with its region and that the access keys are given together.
func (d *Documents) Validate() error {
	if !d.Enabled() {
		return nil
	}
	var errs []error
	if d.Region == "" {
		errs = append(errs, errors.New("DOCUMENTS_S3_REGION must be set when DOCUMENTS_S3_BUCKET is"))
	}
	if (d.AccessKeyID == "") != (d.SecretAccessKey == "") {
		errs = append(errs, errors.New("DOCUMENTS_S3_ACCESS_KEY_ID and DOCUMENTS_S3_SECRET_ACCESS_KEY must be set together"))
	}
	return errors.Join(errs...)
}

// Kit returns the settings in the shape the kit's private file store takes.
func (d *Documents) Kit() filestore.PrivateConfig {
	return filestore.PrivateConfig{
		Bucket: d.Bucket, Region: d.Region, Endpoint: d.Endpoint, AccessKeyID: d.AccessKeyID,
		SecretAccessKey: d.SecretAccessKey, KeyPrefix: d.Prefix, UsePathStyle: d.PathStyle,
	}
}

// MCP holds where the MCP server's trading tools reach routing, which they call with the caller's own API key, and the OAuth sign-in MCP clients use: the issuer, the MCP endpoint's public address, the console consent page and how long each step lives.
type MCP struct {
	RoutingURL      string        `env:"MCP_ROUTING_URL" envDefault:"http://localhost:8080"`
	OAuthIssuer     string        `env:"MCP_OAUTH_ISSUER" envDefault:"http://localhost:8081"`
	ResourceURL     string        `env:"MCP_RESOURCE_URL" envDefault:"http://localhost:8081/v1/mcp"`
	ConsentURL      string        `env:"MCP_CONSENT_URL" envDefault:"http://localhost:3000/oauth/consent"`
	RequestTTL      time.Duration `env:"MCP_OAUTH_REQUEST_TTL" envDefault:"30m"`
	CodeTTL         time.Duration `env:"MCP_OAUTH_CODE_TTL" envDefault:"5m"`
	AccessTokenTTL  time.Duration `env:"MCP_OAUTH_ACCESS_TOKEN_TTL" envDefault:"1h"`
	RefreshTokenTTL time.Duration `env:"MCP_OAUTH_REFRESH_TOKEN_TTL" envDefault:"720h"`
}

// Validate checks that every MCP address is set and is https, or http on localhost, that the issuer has no path and that every lifetime is positive.
func (m *MCP) Validate() error {
	var errs []error
	for _, f := range []struct{ name, value string }{
		{"MCP_ROUTING_URL", m.RoutingURL},
		{"MCP_OAUTH_ISSUER", m.OAuthIssuer},
		{"MCP_RESOURCE_URL", m.ResourceURL},
		{"MCP_CONSENT_URL", m.ConsentURL},
	} {
		if f.value == "" {
			errs = append(errs, errors.New(f.name+" must not be empty"))
			continue
		}
		errs = append(errs, checkServiceURL(f.name, f.value))
	}
	if u, err := url.Parse(m.OAuthIssuer); err == nil && strings.TrimSuffix(u.Path, "/") != "" {
		errs = append(errs, errors.New("MCP_OAUTH_ISSUER must have no path"))
	}
	if m.RequestTTL <= 0 || m.CodeTTL <= 0 || m.AccessTokenTTL <= 0 || m.RefreshTokenTTL <= 0 {
		errs = append(errs, errors.New("MCP_OAUTH_REQUEST_TTL, _CODE_TTL, _ACCESS_TOKEN_TTL and _REFRESH_TOKEN_TTL must be positive"))
	}
	return errors.Join(errs...)
}

// MarketPolicy holds how new markets are checked against app policies and how many notices an app gets.
type MarketPolicy struct {
	WatchDays        int           `env:"MARKET_POLICY_WATCH_DAYS" envDefault:"7"`
	BulkThreshold    int           `env:"MARKET_POLICY_BULK_THRESHOLD" envDefault:"25"`
	MaxNotifyPerHour int           `env:"MARKET_POLICY_MAX_NOTIFY_PER_HOUR" envDefault:"50"`
	DigestTop        int           `env:"MARKET_POLICY_DIGEST_TOP" envDefault:"20"`
	MaxAttempts      int           `env:"MARKET_POLICY_MAX_ATTEMPTS" envDefault:"10"`
	Interval         time.Duration `env:"MARKET_POLICY_INTERVAL" envDefault:"5s"`
	StaleAfter       time.Duration `env:"MARKET_POLICY_STALE_AFTER" envDefault:"15m"`
}

// Validate checks that every market policy count and time is positive.
func (m *MarketPolicy) Validate() error {
	if m.WatchDays < 1 || m.BulkThreshold < 1 || m.MaxNotifyPerHour < 1 || m.DigestTop < 1 || m.MaxAttempts < 1 || m.Interval <= 0 || m.StaleAfter <= 0 {
		return errors.New("MARKET_POLICY_WATCH_DAYS, _BULK_THRESHOLD, _MAX_NOTIFY_PER_HOUR, _DIGEST_TOP, _MAX_ATTEMPTS, _INTERVAL and _STALE_AFTER must be positive")
	}
	return nil
}

// CopyEngine holds how often the copy engine runs, how long it holds an app, how far back it reads fills again, how long it waits to learn an order's outcome and how often trader figures are refreshed.
type CopyEngine struct {
	Every         time.Duration `env:"COPY_ENGINE_EVERY" envDefault:"5s"`
	Lease         time.Duration `env:"COPY_ENGINE_LEASE" envDefault:"2m"`
	Overlap       time.Duration `env:"COPY_ENGINE_OVERLAP" envDefault:"2m"`
	OutcomeWindow time.Duration `env:"COPY_ENGINE_OUTCOME_WINDOW" envDefault:"1m"`
	StatsEvery    time.Duration `env:"COPY_ENGINE_STATS_EVERY" envDefault:"10m"`
}

// Validate checks that every copy engine time is positive and that the lease outlasts a pass.
func (c *CopyEngine) Validate() error {
	if c.Every <= 0 || c.Lease <= 0 || c.Overlap <= 0 || c.OutcomeWindow <= 0 || c.StatsEvery <= 0 {
		return errors.New("COPY_ENGINE_EVERY, _LEASE, _OVERLAP, _OUTCOME_WINDOW and _STATS_EVERY must be positive")
	}
	if c.Lease <= c.Every {
		return errors.New("COPY_ENGINE_LEASE must be longer than COPY_ENGINE_EVERY")
	}
	return nil
}

// APILog holds how long API request logs are kept and how many old rows one delete removes.
type APILog struct {
	Retention   time.Duration `env:"API_LOG_RETENTION" envDefault:"720h"`
	DeleteBatch int           `env:"API_LOG_DELETE_BATCH" envDefault:"5000"`
}

// Validate checks that the retention period and the delete batch are positive.
func (a *APILog) Validate() error {
	if a.Retention <= 0 || a.DeleteBatch <= 0 {
		return errors.New("API_LOG_RETENTION and API_LOG_DELETE_BATCH must be positive")
	}
	return nil
}

// Config gathers every settings section the service needs to start.
type Config struct {
	Server    Server
	Postgres  Postgres
	Redis     Redis
	Auth      Auth
	Console   Console
	Stytch    Stytch
	Secrets   Secrets
	Bootstrap Bootstrap
	Webhooks  Webhooks
	Sync      MarketSync
	Wallet    Wallet
	Documents Documents
	MCP       MCP
	Policy    MarketPolicy
	Copy      CopyEngine
	APILog    APILog
	Abuse     abuse.Settings
}

// validator is any settings section that can check its own values.
type validator interface {
	Validate() error
}

// Load reads all settings from the environment and checks that each section is valid.
func Load() (Config, error) {
	var cfg Config
	if err := load(&cfg.Server, &cfg.Postgres, &cfg.Auth, &cfg.Console, &cfg.Stytch, &cfg.Secrets, &cfg.Bootstrap, &cfg.Webhooks, &cfg.Sync, &cfg.Wallet, &cfg.Documents, &cfg.MCP, &cfg.Policy, &cfg.Copy, &cfg.APILog, &cfg.Abuse); err != nil {
		return cfg, err
	}
	if err := cfg.requireRouting(); err != nil {
		return cfg, err
	}
	if cfg.Sync.Enabled() && cfg.Auth.SigningKey == "" {
		return cfg, errors.New("config: AUTH_SIGNING_KEY must be set when ROUTING_URL is: the market sync calls routing with this service's own tokens")
	}
	if cfg.Wallet.Enabled() && cfg.Auth.SigningKey == "" {
		return cfg, errors.New("config: AUTH_SIGNING_KEY must be set when WALLET_URL is: the console calls the wallet with this service's own tokens")
	}
	redis, err := loadRedis()
	cfg.Redis = redis
	return cfg, err
}

// requireRouting refuses release mode without ROUTING_URL, since the market catalog would then silently stop following routing.
func (c Config) requireRouting() error {
	if c.Server.GinMode == gin.ReleaseMode && !c.Sync.Enabled() {
		return errors.New("config: ROUTING_URL must be set when GIN_MODE is release: without it the market catalog sync is off and the catalog silently freezes")
	}
	return nil
}

// LoadDatabase reads only the server and database settings, which is all that applying migrations needs.
func LoadDatabase() (Config, error) {
	var cfg Config
	return cfg, load(&cfg.Server, &cfg.Postgres)
}

// load reads the given settings sections from the environment and checks each one.
func load(targets ...any) error {
	for _, t := range targets {
		if err := env.Parse(t); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	for _, t := range targets {
		if v, ok := t.(validator); ok {
			if err := v.Validate(); err != nil {
				return fmt.Errorf("config: %w", err)
			}
		}
	}
	return nil
}

// Validate checks that the server settings are positive, consistent with each other and in allowed ranges.
func (s *Server) Validate() error {
	var errs []error
	for _, f := range []struct {
		name string
		v    int64
	}{
		{"RATE_LIMIT_BURST", int64(s.RateLimitBurst)},
		{"REQUEST_TIMEOUT", int64(s.RequestTimeout)},
		{"READ_TIMEOUT", int64(s.ReadTimeout)},
		{"READ_HEADER_TIMEOUT", int64(s.ReadHeaderTimeout)},
		{"HTTP_WRITE_TIMEOUT", int64(s.HTTPWriteTimeout)},
		{"IDLE_TIMEOUT", int64(s.IdleTimeout)},
		{"MAX_HEADER_BYTES", int64(s.MaxHeaderBytes)},
		{"MAX_BODY_BYTES", s.MaxBodyBytes},
		{"GZIP_THRESHOLD_BYTES", int64(s.GzipThreshold)},
		{"SHUTDOWN_TIMEOUT", int64(s.ShutdownTimeout)},
		{"IDEMPOTENCY_TTL", int64(s.IdempotencyTTL)},
		{"IDEMPOTENCY_LOCK", int64(s.IdempotencyLock)},
		{"CORS_BUSINESS_REFRESH", int64(s.CORSBusinessRefresh)},
	} {
		if f.v <= 0 {
			errs = append(errs, fmt.Errorf("%s must be positive", f.name))
		}
	}
	if s.RateLimitRPS <= 0 {
		errs = append(errs, errors.New("RATE_LIMIT_RPS must be positive"))
	}
	if s.LogFormat != logger.FormatJSON && s.LogFormat != logger.FormatConsole {
		errs = append(errs, fmt.Errorf("LOG_FORMAT must be %s or %s", logger.FormatJSON, logger.FormatConsole))
	}
	if s.ServiceName == "" || s.ServiceVersion == "" {
		errs = append(errs, errors.New("SERVICE_NAME and SERVICE_VERSION must not be empty"))
	}
	if !slices.Contains([]string{EnvDevelopment, EnvSandbox, EnvProduction}, s.AppEnv) {
		errs = append(errs, fmt.Errorf("APP_ENV must be %s, %s or %s", EnvDevelopment, EnvSandbox, EnvProduction))
	}
	if !slices.Contains([]string{gin.DebugMode, gin.ReleaseMode, gin.TestMode}, s.GinMode) {
		errs = append(errs, fmt.Errorf("GIN_MODE must be %s, %s or %s", gin.DebugMode, gin.ReleaseMode, gin.TestMode))
	}
	if s.HTTPWriteTimeout <= s.RequestTimeout {
		errs = append(errs, errors.New("HTTP_WRITE_TIMEOUT must exceed REQUEST_TIMEOUT"))
	}
	if s.ShutdownTimeout < s.RequestTimeout {
		errs = append(errs, errors.New("SHUTDOWN_TIMEOUT must be at least REQUEST_TIMEOUT"))
	}
	if s.CORSBusinessRefresh > maxCORSBusinessRefresh {
		errs = append(errs, fmt.Errorf("CORS_BUSINESS_REFRESH must be at most %s, so a change to a business's websites reaches browsers quickly", maxCORSBusinessRefresh))
	}
	if s.IdempotencyLock <= s.RequestTimeout {
		errs = append(errs, errors.New("IDEMPOTENCY_LOCK must exceed REQUEST_TIMEOUT, so a running request never loses its retry key"))
	}
	return errors.Join(errs...)
}

// Kit returns the database settings in the shape the shared Postgres package expects.
func (p *Postgres) Kit(applicationName string) postgres.Config {
	return postgres.Config{
		Host:            p.Host,
		Port:            p.Port,
		User:            p.User,
		Password:        p.Password,
		Database:        p.Database,
		SSLMode:         p.SSLMode,
		ApplicationName: applicationName,
		MaxOpenConns:    p.MaxOpen,
		MaxIdleConns:    p.MaxIdle,
	}
}

// Validate checks that the issuer settings are filled in, name only allowed staff signing methods and do not clash with each other.
func (a *Auth) Validate() error {
	var errs []error
	if a.Audience == "" {
		errs = append(errs, errors.New("AUTH_AUDIENCE must not be empty"))
	}
	if a.ClockSkew < 0 {
		errs = append(errs, errors.New("AUTH_CLOCK_SKEW must not be negative"))
	}
	if (a.SigningKey == "") != (a.SigningKeyID == "") {
		errs = append(errs, errors.New("AUTH_SIGNING_KEY and AUTH_SIGNING_KEY_ID must be set together"))
	}
	if err := auth.CheckAlgorithms(auth.User, a.StaffAlgorithms); len(a.StaffAlgorithms) > 0 && err != nil {
		errs = append(errs, fmt.Errorf("AUTH_STAFF_ALGORITHMS: %w", err))
	}
	for name, jwksURL := range a.ServiceIssuers {
		if name == "" || jwksURL == "" {
			errs = append(errs, errors.New("AUTH_SERVICE_ISSUERS entries must be name=jwksURL"))
		}
		if name == a.StaffIssuer {
			errs = append(errs, errors.New("AUTH_SERVICE_ISSUERS must not reuse AUTH_STAFF_ISSUER"))
		}
	}
	return errors.Join(errs...)
}

// Issuers lists the staff issuer first, with its signing methods and own audience, then each service issuer in name order.
func (a *Auth) Issuers() []auth.Issuer {
	issuers := []auth.Issuer{{Name: a.StaffIssuer, JWKSURL: a.StaffJWKSURL, Kind: auth.User, AllowedAlgs: a.StaffAlgorithms, Audience: a.StaffAudience}}
	for _, name := range slices.Sorted(maps.Keys(a.ServiceIssuers)) {
		issuers = append(issuers, auth.Issuer{Name: name, JWKSURL: a.ServiceIssuers[name], Kind: auth.Service})
	}
	return issuers
}

// Validate checks that the console time limits are positive, the invite link is https (or http on localhost) and the passkey settings are filled in.
func (c *Console) Validate() error {
	var errs []error
	for name, d := range map[string]time.Duration{
		"CONSOLE_SESSION_TTL":  c.SessionTTL,
		"CONSOLE_MFA_WINDOW":   c.MFAWindow,
		"CONSOLE_INVITE_TTL":   c.InviteTTL,
		"CONSOLE_CEREMONY_TTL": c.CeremonyTTL,
	} {
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be positive", name))
		}
	}
	if c.WebAuthnRPID == "" || c.WebAuthnRPName == "" || len(c.WebAuthnOrigins) == 0 {
		errs = append(errs, errors.New("WEBAUTHN_RP_ID, WEBAUTHN_RP_NAME and WEBAUTHN_ORIGINS must not be empty"))
	}
	if c.RecoveryCodes <= 0 {
		errs = append(errs, errors.New("CONSOLE_RECOVERY_CODES must be positive"))
	}
	if u, ok := secureOrLocal(c.InviteURL); !ok || u.RawQuery != "" || u.Fragment != "" {
		errs = append(errs, errors.New("CONSOLE_INVITE_URL must be an https URL with no query, or http://localhost for local work"))
	}
	return errors.Join(errs...)
}

// secureOrLocal parses a link and reports whether it is https with a host, or http on localhost.
func secureOrLocal(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	isLocal := u.Scheme == "http" && u.Hostname() == "localhost"
	isSecure := u.Scheme == "https" && u.Hostname() != ""
	return u, isLocal || isSecure
}

// Enabled reports whether the Stytch keys are set, which switches email, Google and single sign-on on.
func (s *Stytch) Enabled() bool {
	return s.ProjectID != ""
}

// Validate checks that the Stytch keys are given in full or not at all and that they fit the chosen environment.
func (s *Stytch) Validate() error {
	var errs []error
	if s.SSOConnectionLimit < 0 {
		errs = append(errs, errors.New("SSO_CONNECTION_LIMIT must not be negative"))
	}
	if s.Env != idp.StytchEnvTest && s.Env != idp.StytchEnvLive {
		errs = append(errs, fmt.Errorf("STYTCH_ENV must be %s or %s", idp.StytchEnvTest, idp.StytchEnvLive))
	}
	set := []bool{s.ProjectID != "", s.Secret != "", s.PublicToken != "", s.GoogleRedirectURL != "", s.SSORedirectURL != ""}
	if !slices.Contains(set, true) {
		return errors.Join(errs...)
	}
	if slices.Contains(set, false) {
		errs = append(errs, errors.New("STYTCH_PROJECT_ID, STYTCH_SECRET, STYTCH_PUBLIC_TOKEN, STYTCH_GOOGLE_REDIRECT_URL and STYTCH_SSO_REDIRECT_URL must be set together"))
		return errors.Join(errs...)
	}
	if !strings.HasPrefix(s.ProjectID, "project-"+s.Env+"-") {
		errs = append(errs, errors.New("STYTCH_PROJECT_ID must belong to the STYTCH_ENV environment"))
	}
	for name, raw := range map[string]string{
		"STYTCH_GOOGLE_REDIRECT_URL": s.GoogleRedirectURL,
		"STYTCH_SSO_REDIRECT_URL":    s.SSORedirectURL,
	} {
		if _, ok := secureOrLocal(raw); !ok {
			errs = append(errs, fmt.Errorf("%s must be an https URL, or http://localhost for local work", name))
		}
	}
	return errors.Join(errs...)
}

// Validate checks the seal key, the customer reference keys and their current version, and the two time settings.
func (s *Secrets) Validate() error {
	var errs []error
	if key, err := base64.StdEncoding.DecodeString(s.SealKey); err != nil || len(key) != 32 {
		errs = append(errs, errors.New("SECRET_SEAL_KEY must be 32 bytes of base64"))
	}
	for version := range s.CustomerRefKeys {
		if _, err := s.CustomerRefKey(version); err != nil {
			errs = append(errs, err)
		}
	}
	if _, ok := s.CustomerRefKeys[s.CustomerRefVersion]; !ok {
		errs = append(errs, errors.New("CUSTOMER_REF_HMAC_VERSION must name a key in CUSTOMER_REF_HMAC_KEYS"))
	}
	if s.APIKeyLastUsed <= 0 || s.WebhookSecretGrace <= 0 {
		errs = append(errs, errors.New("API_KEY_LAST_USED_EVERY and WEBHOOK_SECRET_ROTATION_GRACE must be positive"))
	}
	return errors.Join(errs...)
}

// CustomerRefKey returns the decoded key for one version of the customer reference fingerprint.
func (s *Secrets) CustomerRefKey(version int16) ([]byte, error) {
	raw, ok := s.CustomerRefKeys[version]
	if !ok {
		return nil, fmt.Errorf("CUSTOMER_REF_HMAC_KEYS has no version %d", version)
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("CUSTOMER_REF_HMAC_KEYS version %d must be 32 bytes of base64", version)
	}
	return key, nil
}

// Validate checks that the first admin is either fully described or left out entirely; the sign-in subject is optional but needs the rest.
func (b *Bootstrap) Validate() error {
	set := []bool{b.AdminID != "", b.AdminEmail != "", b.AdminName != ""}
	if slices.Contains(set, true) && slices.Contains(set, false) {
		return errors.New("BOOTSTRAP_PLATFORM_ADMIN_ID, _EMAIL and _NAME must be set together")
	}
	if b.AdminSubject != "" && b.AdminID == "" {
		return errors.New("BOOTSTRAP_PLATFORM_ADMIN_SUBJECT needs BOOTSTRAP_PLATFORM_ADMIN_ID, _EMAIL and _NAME")
	}
	return nil
}

// Validate checks the dispatcher settings are positive and that a claim outlives one send.
func (w *Webhooks) Validate() error {
	var errs []error
	if w.Batch <= 0 || w.MaxAttempts <= 0 || w.DisableAfter <= 0 {
		errs = append(errs, errors.New("WEBHOOK_BATCH, WEBHOOK_MAX_ATTEMPTS and WEBHOOK_DISABLE_AFTER_FAILURES must be positive"))
	}
	if w.Interval <= 0 || w.Timeout <= 0 {
		errs = append(errs, errors.New("WEBHOOK_INTERVAL and WEBHOOK_TIMEOUT must be positive"))
	}
	if w.Lease < 2*w.Timeout {
		errs = append(errs, errors.New("WEBHOOK_LEASE must be at least twice WEBHOOK_TIMEOUT, so a claim never runs out during one send; it is renewed before every send"))
	}
	return errors.Join(errs...)
}
