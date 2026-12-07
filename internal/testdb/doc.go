// Package testdb gives each test its own empty, fully migrated Postgres
// database and a few ready-made rows to start from.
//
// # How it works
//
// New reads POSTGRES_TEST_DSN, the address of a Postgres 18 server on which
// the test user may create databases. If the variable is not set the test is
// skipped, so the normal test run still passes on a machine with no
// database.
//
// Otherwise New creates a database with a random name, applies every
// migration from the migrations package to it, and drops it when the test
// ends. Tests never share data, so they can run in any order and side by
// side.
//
// Organization, ConsoleUser, Member, App and PlatformUser each insert one
// valid row with a unique name or email and return it with the values the
// database filled in. Any failure in a helper fails the test at once.
//
// The package is for tests only and must not be imported by service code.
package testdb
