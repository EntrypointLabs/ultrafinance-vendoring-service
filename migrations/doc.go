// Package migrations carries the SQL files that create the service's database
// tables, built into the program so it needs no files on disk.
//
// # How it works
//
// Every .sql file in this directory is embedded at build time. New returns
// them as a list that the bun migrator applies in file name order and
// remembers, so each file runs once per database. This package never connects
// to a database itself: the "migrate" command in cmd/vendoring and the test
// helper in internal/testdb do that and pass the list to the migrator.
//
// A file must be named <14 digit timestamp>_<name>.up.sql. To change the
// schema, add a new file; never edit one that has already been applied.
//
// The rules the schema follows, which the Go code relies on:
//
//   - The app is the tenant. Every table that holds an app's data has the
//     primary key (app_id, id), and its links to other tables carry app_id
//     too, so a row can never point at another app's data.
//   - Row ids are time-ordered UUIDs, so sorting by id is sorting by age.
//   - Nothing is deleted. Closed, revoked and retired are timestamps.
//   - Fixed lists of values are check constraints. There are no functions,
//     triggers or row level security: the Go code enforces who may see what.
//   - Secrets the service only has to recognise are stored as a hash; secrets
//     it has to use again are stored encrypted; customers carry no personal
//     data, only a keyed hash of the business's own customer id.
package migrations
