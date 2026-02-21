package main

import (
	"database/sql"
	"os"
	"path/filepath"

	_ "github.com/mattn/go-sqlite3"
)

var DB *sql.DB

func InitDB() {
	dbPath := "./data/auth.db"

	err := os.MkdirAll(filepath.Dir(dbPath), 0755)
	if err != nil {
		panic("Failed to create data directory: " + err.Error())
	}

	DB, err = sql.Open("sqlite3", "./data/auth.db")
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

	DB.Exec(userTable)
	DB.Exec(vaultTable)
}
