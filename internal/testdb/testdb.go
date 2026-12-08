// Package testdb holds test helpers for a real Postgres. New reads POSTGRES_TEST_DSN (skipping the test when it is not
// set), creates a database with a random name, applies every embedded migration and drops it when the test ends.
// The other helpers insert one valid organization, console user, seat, app, staff member, agent or API key with a
// unique name and return the row as the database stored it.
package testdb

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/google/uuid"
	"github.com/uptrace/bun/migrate"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/migrations"
)

// dsnEnv names the environment variable holding the address of a Postgres 18 server tests may create databases on.
const dsnEnv = "POSTGRES_TEST_DSN"

// New creates a fresh, fully migrated database for one test and drops it when the test ends; it skips without POSTGRES_TEST_DSN.
func New(t *testing.T) *postgres.DB {
	t.Helper()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skip(dsnEnv + " not set")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse %s: %v", dsnEnv, err)
	}
	password, _ := u.User.Password()
	cfg := postgres.Config{
		Host:     u.Hostname(),
		Port:     u.Port(),
		User:     u.User.Username(),
		Password: password,
		Database: strings.TrimPrefix(u.Path, "/"),
		SSLMode:  u.Query().Get("sslmode"),
	}
	ctx := context.Background()
	root, err := postgres.New(ctx, cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	name := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := root.ExecContext(ctx, "create database "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	cfg.Database = name
	db, err := postgres.New(ctx, cfg)
	if err != nil {
		t.Fatalf("connect to test database: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		_, _ = root.ExecContext(ctx, "drop database "+name+" with (force)")
		_ = root.Close()
	})
	Migrate(t, db)
	return db
}

// Migrate applies every embedded migration to the database.
func Migrate(t *testing.T, db *postgres.DB) {
	t.Helper()
	ctx := context.Background()
	list, err := migrations.New()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	migrator := migrate.NewMigrator(db.DB, list)
	if err := migrator.Init(ctx); err != nil {
		t.Fatalf("init migrations: %v", err)
	}
	if _, err := migrator.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
}

// Organization inserts an active organization with a unique slug and returns it.
func Organization(t *testing.T, db *postgres.DB) model.Organization {
	t.Helper()
	org := model.Organization{
		Slug:                  "org-" + suffix(),
		LegalName:             "Test Org Ltd",
		DisplayName:           "Test Org",
		CountryOfRegistration: "NG",
		Status:                "active",
	}
	insert(t, db, &org)
	return org
}

// ConsoleUser inserts an active console user with a unique email and returns it.
func ConsoleUser(t *testing.T, db *postgres.DB) model.ConsoleUser {
	t.Helper()
	user := model.ConsoleUser{ID: store.NewID(), Email: "user-" + suffix() + "@example.com", FullName: "Test User"}
	insert(t, db, &user)
	return user
}

// Member gives a console user a live seat with the given role in an organization and returns it.
func Member(t *testing.T, db *postgres.DB, org model.Organization, user model.ConsoleUser, role string) model.OrgMember {
	t.Helper()
	member := model.OrgMember{OrganizationID: org.ID, ID: store.NewID(), ConsoleUserID: user.ID, Role: role}
	insert(t, db, &member)
	return member
}

// App inserts a draft app in an organization and returns it.
func App(t *testing.T, db *postgres.DB, org model.Organization) model.App {
	t.Helper()
	app := model.App{OrganizationID: org.ID, Name: "Test App", Slug: "app-" + suffix()}
	insert(t, db, &app)
	return app
}

// LiveApp inserts a live app in an organization and returns it, so live keys may call it.
func LiveApp(t *testing.T, db *postgres.DB, org model.Organization) model.App {
	t.Helper()
	app := model.App{OrganizationID: org.ID, Name: "Test App", Slug: "app-" + suffix(), Status: "live"}
	insert(t, db, &app)
	return app
}

// PlatformUser inserts an active platform staff member with the given role and returns it.
func PlatformUser(t *testing.T, db *postgres.DB, role string) model.PlatformUser {
	t.Helper()
	id := store.NewID()
	user := model.PlatformUser{ID: id, Subject: id.String(), Email: "staff-" + suffix() + "@example.com", FullName: "Test Staff", Role: role}
	insert(t, db, &user)
	return user
}

// Agent inserts an active agent in an app, made by a new console user, and returns it.
func Agent(t *testing.T, db *postgres.DB, app model.App) model.Agent {
	t.Helper()
	agent := model.Agent{AppID: app.AppID, ID: store.NewID(), Name: "agent-" + suffix(), Status: "active", AllowedTools: []string{}, CreatedBy: ConsoleUser(t, db).ID}
	insert(t, db, &agent)
	return agent
}

// APIKey inserts a key of the kind (secret, publishable or agent) and mode (live or test) with the scopes, and returns it with the token a caller sends.
func APIKey(t *testing.T, db *postgres.DB, app model.App, kind, mode string, agentID *uuid.UUID, scopes ...string) (model.APIKey, string) {
	t.Helper()
	prefix := map[string]string{apikey.KindSecret: "sk", apikey.KindPublishable: "pk", apikey.KindAgent: "ak"}[kind]
	key := model.APIKey{
		AppID: app.AppID, ID: store.NewID(), Kind: kind, KeyID: "uf_" + prefix + "_" + mode + "_" + secret.Token(24), AgentID: agentID,
		Label: "test", Scopes: scopes, CreatedBy: ConsoleUser(t, db).ID,
	}
	token := key.KeyID
	if kind != apikey.KindPublishable {
		raw := secret.Token(48)
		key.SecretHash = secret.Hash(raw)
		token += "." + raw
	}
	insert(t, db, &key)
	return key, token
}

// insert writes one row and reads back the values the database filled in.
func insert(t *testing.T, db *postgres.DB, row any) {
	t.Helper()
	if _, err := db.NewInsert().Model(row).Returning("*").Exec(context.Background()); err != nil {
		t.Fatalf("insert fixture: %v", err)
	}
}

// suffix returns a short random lowercase text for unique fixture names.
func suffix() string {
	return strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
}
