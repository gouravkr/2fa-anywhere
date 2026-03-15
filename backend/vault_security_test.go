package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/bcrypt"
)

func TestUpdateSecurityHandler(t *testing.T) {
	t.Run("updates password-wrapped key after verifying the old password", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		oldHash := "old_pbkdf2_hash"
		bcryptOld, _ := bcrypt.GenerateFromPassword([]byte(oldHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'u@test.com', ?)", string(bcryptOld))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key) VALUES (1, 'old_key_blob')")
		token, _ := generateJWT(1, false)

		payload := SecurityUpdateRequest{
			Email:           "attacker@test.com",
			OldPasswordHash: oldHash,
			NewPasswordHash: "new_pbkdf2_hash",
			NewKdfSalt:      "new_salt",
			NewEncryptedKey: "new_key_blob",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/update-security", bytes.NewBuffer(body))
		req.Header.Set("Authorization", "Bearer "+token)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var updatedKey string
		DB.QueryRow("SELECT encrypted_key FROM vaults WHERE user_id = 1").Scan(&updatedKey)
		assert.Equal(t, "new_key_blob", updatedKey)
	})

	t.Run("rejects an incorrect old password", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		bcryptOld, _ := bcrypt.GenerateFromPassword([]byte("old_pbkdf2_hash"), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'u@test.com', ?)", string(bcryptOld))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'old_key_blob', 'old_data')")
		token, _ := generateJWT(1, false)

		payload := SecurityUpdateRequest{
			OldPasswordHash: "wrong_old_hash",
			NewPasswordHash: "new_pbkdf2_hash",
			NewKdfSalt:      "new_salt",
			NewEncryptedKey: "new_key_blob",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/update-security", bytes.NewBuffer(body))
		req.Header.Set("Authorization", "Bearer "+token)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("requires a valid jwt", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		payload := SecurityUpdateRequest{
			OldPasswordHash: "old_pbkdf2_hash",
			NewPasswordHash: "new_pbkdf2_hash",
			NewKdfSalt:      "new_salt",
			NewEncryptedKey: "new_key_blob",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/update-security", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("updates encrypted vault data when a rotated payload is provided", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		oldHash := "old_pbkdf2_hash"
		bcryptOld, _ := bcrypt.GenerateFromPassword([]byte(oldHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'u@test.com', ?)", string(bcryptOld))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'old_key_blob', 'old_data_blob')")
		token, _ := generateJWT(1, false)

		newData := "new_data_blob"
		payload := SecurityUpdateRequest{
			OldPasswordHash:  oldHash,
			NewPasswordHash:  "new_pbkdf2_hash",
			NewKdfSalt:       "new_salt",
			NewEncryptedKey:  "new_key_blob",
			NewEncryptedData: &newData,
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/update-security", bytes.NewBuffer(body))
		req.Header.Set("Authorization", "Bearer "+token)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var updatedData string
		DB.QueryRow("SELECT encrypted_data FROM vaults WHERE user_id = 1").Scan(&updatedData)
		assert.Equal(t, "new_data_blob", updatedData)
	})

	t.Run("rolls back password changes when the vault update fails", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		initialPass := "initial_pbkdf2_hash"
		bcryptInitial, _ := bcrypt.GenerateFromPassword([]byte(initialPass), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'rollback@test.com', ?)", string(bcryptInitial))
		token, _ := generateJWT(1, false)

		_, err := DB.Exec("DROP TABLE vaults")
		assert.NoError(t, err)

		payload := SecurityUpdateRequest{
			Email:           "rollback@test.com",
			OldPasswordHash: initialPass,
			NewPasswordHash: "should_not_save_hash",
			NewKdfSalt:      "new_salt",
			NewEncryptedKey: "new_key_blob",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/update-security", bytes.NewBuffer(body))
		req.Header.Set("Authorization", "Bearer "+token)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)

		var currentHash string
		DB.QueryRow("SELECT password_hash FROM users WHERE email = ?", "rollback@test.com").Scan(&currentHash)
		err = bcrypt.CompareHashAndPassword([]byte(currentHash), []byte(initialPass))
		assert.NoError(t, err, "password should remain unchanged after rollback")
	})
}

func TestUpdateVaultHandler(t *testing.T) {
	t.Run("uses the authenticated user id instead of the request body user id", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		authHash := "sync_pbkdf2_hash"
		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'one@test.com', ?)", string(bcryptHash))
		DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (2, 'two@test.com', ?)", string(bcryptHash))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'key1', 'data1')")
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (2, 'key2', 'data2')")

		token, _ := generateJWT(1, false)
		payload := map[string]interface{}{
			"user_id":        2,
			"encrypted_data": "updated-by-user-1",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/sync", bytes.NewBuffer(body))
		req.Header.Set("Authorization", "Bearer "+token)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var userOneData string
		var userTwoData string
		DB.QueryRow("SELECT encrypted_data FROM vaults WHERE user_id = 1").Scan(&userOneData)
		DB.QueryRow("SELECT encrypted_data FROM vaults WHERE user_id = 2").Scan(&userTwoData)

		assert.Equal(t, "updated-by-user-1", userOneData)
		assert.Equal(t, "data2", userTwoData)
	})

	t.Run("requires a valid jwt", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		payload := map[string]interface{}{
			"user_id":        1,
			"encrypted_data": "unauthorized-write",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/sync", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("rejects oversized sync payloads", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		authHash := "sync_pbkdf2_hash"
		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'one@test.com', ?)", string(bcryptHash))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'key1', 'data1')")

		token, _ := generateJWT(1, false)
		payload := map[string]interface{}{
			"user_id":        1,
			"encrypted_data": strings.Repeat("A", int(maxSyncRequestBytes)),
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/sync", bytes.NewBuffer(body))
		req.Header.Set("Authorization", "Bearer "+token)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
	})
}
