package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "github.com/mattn/go-sqlite3"
)

var DB *sql.DB

// InitDB initializes the database connection and creates necessary tables if they don't exist
func InitDB() {
	dbPath := "./data/auth.db"
	initDBAtPath(dbPath)
}

// initDBAtPath initializes the database at the specified path, creating necessary tables and ensuring schema is up to date
// This allows for flexibility in testing with different database files
// The function automatically conducts database migrations.
func initDBAtPath(dbPath string) {
	err := os.MkdirAll(filepath.Dir(dbPath), 0755)
	if err != nil {
		panic("Failed to create data directory: " + err.Error())
	}

	DB, err = sql.Open("sqlite3", dbPath)
	if err != nil {
		panic(err)
	}

	if err = DB.Ping(); err != nil {
		panic("Failed to connect to DB: " + err.Error())
	}

	userTable := `CREATE TABLE IF NOT EXISTS users(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		email TEXT UNIQUE,
		password_hash TEXT,
		is_admin BOOLEAN DEFAULT FALSE,
		kdf_salt TEXT
	)`

	vaultTable := `CREATE TABLE IF NOT EXISTS vaults(
		user_id INTEGER PRIMARY KEY,
		encrypted_key TEXT,
		encrypted_data TEXT,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(user_id) REFERENCES users(id)
	)`

	settingsTable := `CREATE TABLE IF NOT EXISTS app_settings(
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_by INTEGER,
		updated_on DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(updated_by) REFERENCES users(id)
	)`

	DB.Exec(userTable)
	DB.Exec(vaultTable)
	DB.Exec(settingsTable)
	ensureColumn("app_settings", "updated_by", "ALTER TABLE app_settings ADD COLUMN updated_by INTEGER REFERENCES users(id)")
	ensureColumn("app_settings", "updated_on", "ALTER TABLE app_settings ADD COLUMN updated_on DATETIME DEFAULT CURRENT_TIMESTAMP")
	DB.Exec("INSERT OR IGNORE INTO app_settings (key, value, updated_on) VALUES ('signup_enabled', 'true', CURRENT_TIMESTAMP)")
}

// ensureColumn checks if a specific column exists in a table, and if not, executes the provided ALTER TABLE statement to add it
// This is a simple migration helper to ensure the database schema is up to date without needing a full migration framework
func ensureColumn(tableName, columnName, alterSQL string) {
	rows, err := DB.Query(fmt.Sprintf("PRAGMA table_info(%s)", tableName))
	if err != nil {
		panic(err)
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name string
		var dataType string
		var notNull int
		var defaultValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &pk); err != nil {
			panic(err)
		}
		if name == columnName {
			return
		}
	}

	if err := rows.Err(); err != nil {
		panic(err)
	}

	if _, err := DB.Exec(alterSQL); err != nil {
		panic(err)
	}
}
