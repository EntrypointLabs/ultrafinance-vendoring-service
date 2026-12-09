// Package oauth lets MCP clients sign in with OAuth 2.1: they register, send a console user to approve them for one
// app, swap the one-time code with PKCE for short access tokens and rotating refresh tokens bound to the MCP endpoint,
// and the MCP guard turns an access token into the API key made at approval, sealed here and used for upstream calls.
// Only hashes of handles, codes and tokens are stored; a replayed code or token, or the client, revokes the grant.
package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// reuseReason is the reason written on an API key revoked because a code or refresh token was used twice.
const reuseReason = "an MCP sign-in code or refresh token was used twice"

// clientRevokedReason is the reason written on an API key revoked because the MCP client revoked one of its tokens.
const clientRevokedReason = "the MCP client revoked its access"

// Service runs the OAuth sign-in for MCP clients and turns their access tokens into API key tokens.
type Service struct {
	db     *bun.DB
	sealer secret.Sealer
	keys   *credential.Service
	cfg    config.MCP
	log    *zap.Logger
}

// NewService returns the OAuth sign-in over the database, sealing key tokens with the sealer and revoking keys through keys.
func NewService(db *bun.DB, sealer secret.Sealer, keys *credential.Service, cfg config.MCP, log *zap.Logger) *Service {
	return &Service{db: db, sealer: sealer, keys: keys, cfg: cfg, log: log}
}

// ResourceMetadata returns the protected resource metadata of the MCP endpoint.
func (s *Service) ResourceMetadata() ResourceMetadata {
	return ResourceMetadata{
		Resource:               s.cfg.ResourceURL,
		AuthorizationServers:   []string{s.cfg.OAuthIssuer},
		ScopesSupported:        []string{ScopeMCP},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "UltraFinance MCP",
	}
}

// ServerMetadata returns the authorization server metadata.
func (s *Service) ServerMetadata() ServerMetadata {
	return ServerMetadata{
		Issuer:                                 s.cfg.OAuthIssuer,
		AuthorizationEndpoint:                  s.cfg.OAuthIssuer + AuthorizePath,
		TokenEndpoint:                          s.cfg.OAuthIssuer + TokenPath,
		RegistrationEndpoint:                   s.cfg.OAuthIssuer + RegisterPath,
		RevocationEndpoint:                     s.cfg.OAuthIssuer + RevokePath,
		ScopesSupported:                        []string{ScopeMCP},
		ResponseTypesSupported:                 []string{responseCode},
		ResponseModesSupported:                 []string{"query"},
		GrantTypesSupported:                    []string{grantCode, grantRefresh},
		TokenEndpointAuthMethodsSupported:      []string{authNone},
		RevocationEndpointAuthMethodsSupported: []string{authNone},
		CodeChallengeMethodsSupported:          []string{methodS256},
		AuthorizationResponseISSSupported:      true,
	}
}

// Register saves a public client and returns it; the same name and redirect addresses always give the same client id, so a repeated registration adds nothing.
func (s *Service) Register(ctx context.Context, req RegisterRequest) (RegisterResponse, error) {
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirects {
		return RegisterResponse{}, fail(http.StatusBadRequest, "invalid_redirect_uri", "send between 1 and 10 redirect_uris")
	}
	for _, uri := range req.RedirectURIs {
		if err := checkRedirect(uri); err != nil {
			return RegisterResponse{}, fail(http.StatusBadRequest, "invalid_redirect_uri", uri+": "+err.Error())
		}
	}
	name := cleanName(req.ClientName)
	row, err := saveClient(ctx, s.db, model.OAuthClient{ClientID: clientID(name, req.RedirectURIs), ClientName: name, RedirectURIs: req.RedirectURIs})
	if err != nil {
		return RegisterResponse{}, err
	}
	return RegisterResponse{
		ClientID:                row.ClientID,
		ClientIDIssuedAt:        row.CreatedAt.Unix(),
		ClientName:              row.ClientName,
		RedirectURIs:            row.RedirectURIs,
		GrantTypes:              []string{grantCode, grantRefresh},
		ResponseTypes:           []string{responseCode},
		TokenEndpointAuthMethod: authNone,
		Scope:                   ScopeMCP,
	}, nil
}

// Client returns the registered client and the redirect address a request may use, or an error that must be shown rather than sent to the client.
func (s *Service) Client(ctx context.Context, clientID, redirectURI string) (model.OAuthClient, string, error) {
	client, err := findClient(ctx, s.db, clientID)
	if errors.Is(err, store.ErrNotFound) {
		return model.OAuthClient{}, "", fail(http.StatusBadRequest, "invalid_client", "client_id is not registered")
	}
	if err != nil {
		return model.OAuthClient{}, "", err
	}
	if redirectURI == "" && len(client.RedirectURIs) == 1 {
		return client, client.RedirectURIs[0], nil
	}
	if !slices.ContainsFunc(client.RedirectURIs, func(registered string) bool { return sameRedirect(registered, redirectURI) }) {
		return model.OAuthClient{}, "", invalidRequest("redirect_uri is not one the client registered")
	}
	return client, redirectURI, nil
}

// Begin saves a sign-in request for a known client and redirect address and returns the console consent page to send the browser to.
func (s *Service) Begin(ctx context.Context, client model.OAuthClient, redirectURI string, req authorizeRequest) (string, error) {
	switch {
	case req.ResponseType != responseCode:
		return "", fail(http.StatusBadRequest, "unsupported_response_type", "response_type must be code")
	case req.CodeChallenge == "" || !validVerifier(req.CodeChallenge):
		return "", invalidRequest("code_challenge must be a PKCE S256 challenge")
	case req.CodeChallengeMethod != methodS256:
		return "", invalidRequest("code_challenge_method must be S256")
	case len(req.State) > maxState:
		return "", invalidRequest("state is too long")
	case req.Resource != "" && !s.ownResource(req.Resource):
		return "", fail(http.StatusBadRequest, "invalid_target", "resource must be "+s.cfg.ResourceURL)
	}
	handle := secret.Token(tokenLength)
	row := model.OAuthAuthorization{
		RequestHash:   secret.Hash(handle),
		ClientID:      client.ClientID,
		RedirectURI:   redirectURI,
		CodeChallenge: req.CodeChallenge,
		Scope:         ScopeMCP,
		Resource:      s.cfg.ResourceURL,
		ExpiresAt:     store.Now().Add(s.cfg.RequestTTL),
	}
	if req.State != "" {
		row.State = &req.State
	}
	if err := insertAuthorization(ctx, s.db, &row); err != nil {
		return "", err
	}
	return withQuery(s.cfg.ConsentURL, url.Values{"request": {handle}}), nil
}

// ErrorRedirect returns the client's redirect address carrying an OAuth error and the client's state.
func (s *Service) ErrorRedirect(redirectURI, state string, e *oauthError) string {
	q := url.Values{"error": {e.body.Code}, "error_description": {e.body.Description}, "iss": {s.cfg.OAuthIssuer}}
	if state != "" {
		q.Set("state", state)
	}
	return withQuery(redirectURI, q)
}

// Request returns the sign-in request with the given handle as the consent page shows it.
func (s *Service) Request(ctx context.Context, handle string) (RequestView, error) {
	row, err := findRequest(ctx, s.db, secret.Hash(handle))
	if err != nil {
		return RequestView{}, err
	}
	client, err := findClient(ctx, s.db, row.ClientID)
	if err != nil {
		return RequestView{}, err
	}
	host := row.RedirectURI
	if u, err := url.Parse(row.RedirectURI); err == nil && u.Host != "" {
		host = u.Host
	}
	return RequestView{ClientName: client.ClientName, RedirectURI: row.RedirectURI, RedirectHost: host, Scope: row.Scope, Status: row.Status, ExpiresAt: row.ExpiresAt}, nil
}

// Approve lets the client act for the caller's app: the first approval makes a secret API key with the given scopes and seals its token, and every approval by the same user for the same app hands out a fresh one-time code until one is used.
func (s *Service) Approve(ctx context.Context, handle string, by credential.Caller, req ApproveRequest, scopes []string) (RedirectResponse, error) {
	if by.UserID == nil {
		return RedirectResponse{}, httperror.Forbidden("only a signed-in console user can approve an MCP client")
	}
	code := codePrefix + secret.Token(tokenLength)
	var out RedirectResponse
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		row, err := lockRequest(ctx, tx, secret.Hash(handle))
		if err != nil {
			return err
		}
		now := store.Now()
		if err := decidable(row, now); err != nil {
			return err
		}
		switch row.Status {
		case statusDenied:
			return httperror.Conflict("this request was denied; start the connection again from your MCP client")
		case statusApproved:
			if *row.DecidedBy != *by.UserID || *row.AppID != by.AppID {
				return httperror.Conflict("this request was already approved")
			}
		default:
			if err := s.grant(ctx, tx, &row, by, req, scopes, now); err != nil {
				return err
			}
		}
		expires := now.Add(s.cfg.CodeTTL)
		row.CodeHash, row.CodeExpiresAt = secret.Hash(code), &expires
		if err := saveDecision(ctx, tx, &row); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return httperror.Conflict("this request's code was already used")
			}
			return err
		}
		out.RedirectTo = withQuery(row.RedirectURI, s.answer(row, url.Values{"code": {code}}))
		return nil
	})
	return out, err
}

// grant makes the API key an approved request stands for and fills in the approval.
func (s *Service) grant(ctx context.Context, tx bun.IDB, row *model.OAuthAuthorization, by credential.Caller, req ApproveRequest, scopes []string, now time.Time) error {
	client, err := findClient(ctx, tx, row.ClientID)
	if err != nil {
		return err
	}
	label := []rune(labelPrefix + client.ClientName)
	key, token, err := credential.CreateAPIKeyIn(ctx, tx, by, credential.CreateAPIKeyRequest{
		Kind:   apikey.KindSecret,
		Mode:   req.Mode,
		Label:  string(label[:min(len(label), maxLabel)]),
		Scopes: scopes,
	})
	if err != nil {
		return err
	}
	sealed, ref, err := s.sealer.Seal([]byte(token))
	if err != nil {
		return err
	}
	appID, keyID := by.AppID, key.ID
	row.Status, row.DecidedBy, row.DecidedAt = statusApproved, by.UserID, &now
	row.AppID, row.APIKeyID, row.KeyTokenEnc, row.KeyTokenRef = &appID, &keyID, sealed, &ref
	return nil
}

// Deny refuses a pending request and returns where to send the browser; denying it again gives the same answer.
func (s *Service) Deny(ctx context.Context, handle string, userID uuid.UUID) (RedirectResponse, error) {
	var out RedirectResponse
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		row, err := lockRequest(ctx, tx, secret.Hash(handle))
		if err != nil {
			return err
		}
		now := store.Now()
		switch {
		case row.Status == statusApproved:
			return httperror.Conflict("this request was already approved")
		case row.Status == statusPending:
			if err := decidable(row, now); err != nil {
				return err
			}
			row.Status, row.DecidedBy, row.DecidedAt = statusDenied, &userID, &now
			if err := saveDecision(ctx, tx, &row); err != nil {
				return err
			}
		}
		denied := fail(http.StatusBadRequest, "access_denied", "the user did not allow access")
		out.RedirectTo = s.ErrorRedirect(row.RedirectURI, deref(row.State), denied)
		return nil
	})
	return out, err
}

// decidable refuses a request that expired before anyone decided on it.
func decidable(row model.OAuthAuthorization, now time.Time) error {
	if row.Status != statusDenied && !now.Before(row.ExpiresAt) {
		return httperror.Conflict("this request expired; start the connection again from your MCP client")
	}
	return nil
}

// answer adds the client's state and the issuer to the values sent back to the client.
func (s *Service) answer(row model.OAuthAuthorization, q url.Values) url.Values {
	q.Set("iss", s.cfg.OAuthIssuer)
	if row.State != nil {
		q.Set("state", *row.State)
	}
	return q
}

// Token runs the token endpoint for either grant and returns new tokens, or an OAuth error.
func (s *Service) Token(ctx context.Context, req tokenRequest) (TokenResponse, error) {
	if req.ClientID == "" {
		return TokenResponse{}, invalidClient("client_id is required")
	}
	if req.Resource != "" && !s.ownResource(req.Resource) {
		return TokenResponse{}, fail(http.StatusBadRequest, "invalid_target", "resource must be "+s.cfg.ResourceURL)
	}
	switch req.GrantType {
	case grantCode:
		return s.exchange(ctx, req)
	case grantRefresh:
		return s.refresh(ctx, req)
	}
	return TokenResponse{}, fail(http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
}

// exchange swaps a one-time code and its PKCE verifier for tokens; a code shown a second time revokes everything issued from it.
func (s *Service) exchange(ctx context.Context, req tokenRequest) (TokenResponse, error) {
	if req.Code == "" || !validVerifier(req.CodeVerifier) {
		return TokenResponse{}, invalidRequest("code and a code_verifier of 43 to 128 characters are required")
	}
	hash := secret.Hash(req.Code)
	var out TokenResponse
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		now := store.Now()
		row, err := useCode(ctx, tx, hash, now)
		if errors.Is(err, store.ErrNotFound) {
			return invalidGrant("the code is unknown or was already used")
		}
		if err != nil {
			return err
		}
		switch {
		case row.CodeExpiresAt == nil || !now.Before(*row.CodeExpiresAt):
			return invalidGrant("the code expired")
		case row.ClientID != req.ClientID:
			return invalidGrant("the code was issued to another client")
		case req.RedirectURI != "" && req.RedirectURI != row.RedirectURI:
			return invalidGrant("redirect_uri does not match the authorization request")
		case !challengeMet(row.CodeChallenge, req.CodeVerifier):
			return invalidGrant("code_verifier does not match the code_challenge")
		}
		out, err = s.issue(ctx, tx, row.ID, now)
		return err
	})
	if isGrantError(err) {
		if used, findErr := usedCode(ctx, s.db, hash); findErr == nil && used.CodeUsedAt != nil {
			s.revokeReplayed(ctx, used)
		}
	}
	return out, err
}

// refresh swaps a refresh token for new tokens; a refresh token shown a second time revokes the whole authorization.
func (s *Service) refresh(ctx context.Context, req tokenRequest) (TokenResponse, error) {
	if req.RefreshToken == "" {
		return TokenResponse{}, invalidRequest("refresh_token is required")
	}
	hash := secret.Hash(req.RefreshToken)
	var out TokenResponse
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		now := store.Now()
		token, err := useRefresh(ctx, tx, hash, now)
		if errors.Is(err, store.ErrNotFound) {
			return invalidGrant("the refresh token is unknown, used or expired")
		}
		if err != nil {
			return err
		}
		row, err := liveAuthorization(ctx, tx, token.AuthorizationID, now)
		if errors.Is(err, store.ErrNotFound) {
			return invalidGrant("access was revoked; connect again")
		}
		if err != nil {
			return err
		}
		if row.ClientID != req.ClientID {
			return invalidGrant("the refresh token was issued to another client")
		}
		out, err = s.issue(ctx, tx, row.ID, now)
		return err
	})
	if isGrantError(err) {
		if used, findErr := usedRefresh(ctx, s.db, hash); findErr == nil {
			if row, findErr := findAuthorization(ctx, s.db, used.AuthorizationID); findErr == nil {
				s.revokeReplayed(ctx, row)
			}
		}
	}
	return out, err
}

// findAuthorization returns the authorization with the given id.
func findAuthorization(ctx context.Context, db bun.IDB, id uuid.UUID) (model.OAuthAuthorization, error) {
	var row model.OAuthAuthorization
	err := db.NewSelect().Model(&row).Where("id = ?", id).Scan(ctx)
	return row, wrap(err, "reading an authorization")
}

// isGrantError reports whether the token endpoint refused a code or refresh token as invalid_grant.
func isGrantError(err error) bool {
	oe, ok := errors.AsType[*oauthError](err)
	return ok && oe.body.Code == "invalid_grant"
}

// issue saves and returns a new access token and refresh token for the authorization.
func (s *Service) issue(ctx context.Context, tx bun.IDB, authorizationID uuid.UUID, now time.Time) (TokenResponse, error) {
	access, refresh := accessPrefix+secret.Token(tokenLength), refreshPrefix+secret.Token(tokenLength)
	rows := []model.OAuthToken{
		{TokenHash: secret.Hash(access), AuthorizationID: authorizationID, Kind: kindAccess, ExpiresAt: now.Add(s.cfg.AccessTokenTTL)},
		{TokenHash: secret.Hash(refresh), AuthorizationID: authorizationID, Kind: kindRefresh, ExpiresAt: now.Add(s.cfg.RefreshTokenTTL)},
	}
	if err := insertTokens(ctx, tx, rows); err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{AccessToken: access, TokenType: tokenTypeName, ExpiresIn: int64(s.cfg.AccessTokenTTL.Seconds()), RefreshToken: refresh, Scope: ScopeMCP}, nil
}

// revokeReplayed revokes an authorization whose code or refresh token was used twice, and the API key it stands for, logging a failure instead of returning it.
func (s *Service) revokeReplayed(ctx context.Context, row model.OAuthAuthorization) {
	if err := s.revokeGrant(ctx, row, reuseReason); err != nil {
		s.log.Error("oauth replay revoke failed", zap.Error(err))
	}
}

// revokeGrant revokes an authorization and the API key it stands for, writing the reason on the key; doing it again changes nothing.
func (s *Service) revokeGrant(ctx context.Context, row model.OAuthAuthorization, reason string) error {
	if err := revokeAuthorization(ctx, s.db, row.ID, store.Now()); err != nil {
		return err
	}
	if row.AppID == nil || row.APIKeyID == nil {
		return nil
	}
	by := credential.Caller{AppID: *row.AppID, Actor: audit.Actor{Type: audit.ActorSystem, ID: "oauth"}}
	_, err := s.keys.RevokeAPIKey(ctx, by, *row.APIKeyID, credential.RevokeAPIKeyRequest{Reason: reason})
	return err
}

// Revoke ends the grant behind an access or refresh token and revokes its API key, as RFC 7009 asks: a token that is unknown, spent or another client's is left alone and still reported as done.
func (s *Service) Revoke(ctx context.Context, req revokeRequest) error {
	if req.ClientID == "" {
		return invalidClient("client_id is required")
	}
	if _, err := findClient(ctx, s.db, req.ClientID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return invalidClient("client_id is not registered")
		}
		return err
	}
	if req.Token == "" {
		return invalidRequest("token is required")
	}
	token, err := liveToken(ctx, s.db, secret.Hash(req.Token), store.Now())
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	row, err := findAuthorization(ctx, s.db, token.AuthorizationID)
	if err != nil {
		return err
	}
	if row.ClientID != req.ClientID {
		return nil
	}
	return s.revokeGrant(ctx, row, clientRevokedReason)
}

// Owns reports whether a bearer token is an MCP access token.
func (s *Service) Owns(token string) bool {
	return strings.HasPrefix(token, accessPrefix)
}

// KeyToken returns the API key token behind a live access token issued for this MCP endpoint; ok is false for any other token.
func (s *Service) KeyToken(ctx context.Context, token string) (string, bool, error) {
	row, err := accessAuthorization(ctx, s.db, secret.Hash(token), store.Now())
	if errors.Is(err, store.ErrNotFound) || (err == nil && row.Resource != s.cfg.ResourceURL) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if row.KeyTokenRef == nil {
		return "", false, nil
	}
	plain, err := s.sealer.Open(row.KeyTokenEnc, *row.KeyTokenRef)
	if err != nil {
		return "", false, err
	}
	return string(plain), true, nil
}

// ownResource reports whether a resource indicator names this MCP endpoint, by its address or its origin, ignoring letter case in the scheme and host and a trailing slash.
func (s *Service) ownResource(raw string) bool {
	own, err := url.Parse(s.cfg.ResourceURL)
	if err != nil {
		return false
	}
	asked := canonical(raw)
	return asked != "" && (asked == canonical(s.cfg.ResourceURL) || asked == canonical(own.Scheme+"://"+own.Host))
}

// canonical lowers the scheme and host of an address and drops a trailing slash, or returns empty for an address with a fragment or no host.
func canonical(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimSuffix(u.EscapedPath(), "/")
}

// checkRedirect accepts an https address, an http address on the loopback interface, or an app's own scheme, with no fragment.
func checkRedirect(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || !u.IsAbs():
		return errors.New("must be an absolute address")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return errors.New("must not have a fragment")
	case u.Scheme == "https":
		if u.Host == "" {
			return errors.New("must name a host")
		}
	case u.Scheme == "http":
		if !loopback(u.Hostname()) {
			return errors.New("http is allowed only on localhost")
		}
	case slices.Contains([]string{"javascript", "data", "file", "vbscript", "about", "blob"}, strings.ToLower(u.Scheme)):
		return errors.New("this scheme is not allowed")
	}
	return nil
}

// loopback reports whether a host is the loopback interface.
func loopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// sameRedirect reports whether a redirect address matches a registered one exactly, or, on the loopback interface, in everything but the port.
func sameRedirect(registered, asked string) bool {
	if registered == asked {
		return true
	}
	r, err1 := url.Parse(registered)
	a, err2 := url.Parse(asked)
	if err1 != nil || err2 != nil || r.Scheme != "http" || a.Scheme != "http" || !loopback(r.Hostname()) {
		return false
	}
	return r.Hostname() == a.Hostname() && r.EscapedPath() == a.EscapedPath() && r.RawQuery == a.RawQuery && a.Fragment == ""
}

// clientID works out a client id from the client's name and redirect addresses.
func clientID(name string, redirects []string) string {
	sum := sha256.Sum256([]byte(name + "\n" + strings.Join(redirects, "\n")))
	return clientPrefix + base64.RawURLEncoding.EncodeToString(sum[:24])
}

// cleanName trims a client name, drops control characters and shortens it, or names an unnamed client.
func cleanName(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name))
	runes := []rune(name)
	if len(runes) == 0 {
		return defaultName
	}
	return strings.TrimSpace(string(runes[:min(len(runes), maxLabel-len(labelPrefix))]))
}

// validVerifier reports whether a PKCE verifier or S256 challenge is 43 to 128 unreserved characters.
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	return !strings.ContainsFunc(v, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r))
	})
}

// challengeMet reports whether the S256 hash of the verifier is the stored challenge.
func challengeMet(challenge, verifier string) bool {
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

// withQuery adds the values to an address's query, keeping any query it already has.
func withQuery(raw string, values url.Values) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	for k, v := range values {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// deref returns the text a pointer holds, or empty for nil.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
