package main

type User struct {
	ID           int    `json:"id"`
	Email        string `json:"email"`
	IsAdmin      bool   `json:"is_admin"`
	PasswordHash string `json:"-"`
	KdfSalt      string `json:"Kdf_salt"`
}

type Vault struct {
	UserID        int    `json:"user_id"`
	EncryptedKey  string `json:"encrypted_key"`  // Key encrypted by user password
	EncryptedData string `json:"encrypted_data"` // TOTP secrets encrypted by key
	UpdatedAt     string `json:"updated_at"`
	KdfSalt       string `json:"salt"`
}
