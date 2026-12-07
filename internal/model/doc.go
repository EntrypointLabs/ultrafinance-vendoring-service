// Package model holds one Go struct for each database table, so the rest of
// the service can read and write rows without spelling out column names.
//
// # How it works
//
// model.go was generated once from the schema in the migrations package and
// is now kept by hand: when a migration changes a table, change its struct
// in the same change. The structs hold data only. They have no methods and
// make no decisions.
//
// Each struct is tagged for bun with its table and columns:
//
//   - A column that may be empty is a pointer; nil means null.
//   - A column with a database default is left out of an insert when the Go
//     value is zero, so the database fills it in. Insert with "returning *"
//     to read the filled-in values back.
//   - Money and other exact numbers are decimal.Decimal, never float.
//   - JSON columns are raw JSON, list columns are slices, and network
//     addresses are text.
//
// Structs for tables that hold an app's data have AppID as part of their key.
// Code that queries them must always filter by app_id, because the database
// has no row level security to do it. The same goes for OrganizationID on the
// organization's own tables.
package model
