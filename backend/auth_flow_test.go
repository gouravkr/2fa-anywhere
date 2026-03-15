package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/bcrypt"
)

func TestLoginHandler(t *testing.T) {
	t.Run("returns vault data and jwt for valid credentials", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		mockAuthHash := "my_mock_pbkdf2_hash"
		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(mockAuthHash), bcrypt.DefaultCost)

		DB.Exec("INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)", "test@example.com", string(hashedPassword), "salt_b64")
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'key_blob', 'data_blob')")

		body, _ := json.Marshal(map[string]string{
			"email":         "test@example.com",
			"password_hash": mockAuthHash,
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/login", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var resp map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		assert.Equal(t, "key_blob", resp["encrypted_key"])
		assert.NotEmpty(t, resp["token"])
		assert.Equal(t, false, resp["is_admin"])
		assert.Equal(t, float64(3600), resp["expires_in"])
	})

	t.Run("rejects wrong password", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("correct_hash"), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)", "test@example.com", string(hashedPassword), "salt_b64")
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'key_blob', 'data_blob')")

		body, _ := json.Marshal(map[string]string{
			"email":         "test@example.com",
			"password_hash": "wrong_hash",
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/login", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("rejects nonexistent user", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		body, _ := json.Marshal(map[string]string{
			"email":         "missing@example.com",
			"password_hash": "hash",
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/login", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("fails when vault row is missing", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("correct_hash"), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)", "test@example.com", string(hashedPassword), "salt")

		body, _ := json.Marshal(map[string]string{
			"email":         "test@example.com",
			"password_hash": "correct_hash",
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/login", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

func TestRegisterHandler(t *testing.T) {
	t.Run("rejects requests with the wrong setup key", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		t.Setenv("INITIAL_SETUP_KEY", "expected-setup-key")
		router := SetupRouter()

		payload := map[string]string{
			"email":          "admin@example.com",
			"password_hash":  "pbkdf2_client_hash",
			"kdf_salt":       "random_salt_b64",
			"encrypted_key":  "encrypted_master_key_blob",
			"encrypted_data": "[]",
			"setup_key":      "wrong-key",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/admin-signup", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)

		var count int
		DB.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
		assert.Equal(t, 0, count)
	})

	t.Run("returns server error when setup key is not configured", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		t.Setenv("INITIAL_SETUP_KEY", "")
		router := SetupRouter()

		payload := map[string]string{
			"email":         "admin@example.com",
			"password_hash": "pbkdf2_client_hash",
			"kdf_salt":      "random_salt_b64",
			"encrypted_key": "encrypted_master_key_blob",
			"setup_key":     "any-key",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/admin-signup", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})

	t.Run("rejects bootstrap when an admin already exists", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		t.Setenv("INITIAL_SETUP_KEY", "expected-setup-key")
		router := SetupRouter()

		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte("admin_hash"), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@example.com', ?, true)", string(bcryptHash))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'key', 'data')")

		payload := map[string]string{
			"email":         "second-admin@example.com",
			"password_hash": "pbkdf2_client_hash",
			"kdf_salt":      "random_salt_b64",
			"encrypted_key": "encrypted_master_key_blob",
			"setup_key":     "expected-setup-key",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/admin-signup", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
	})

	t.Run("rolls back user creation when admin vault creation fails", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		t.Setenv("INITIAL_SETUP_KEY", "expected-setup-key")
		router := SetupRouter()

		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte("seed_hash"), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'seed@example.com', ?, false)", string(bcryptHash))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (2, 'taken', 'taken')")

		payload := map[string]string{
			"email":         "admin@example.com",
			"password_hash": "pbkdf2_client_hash",
			"kdf_salt":      "random_salt_b64",
			"encrypted_key": "encrypted_master_key_blob",
			"setup_key":     "expected-setup-key",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/admin-signup", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)

		var count int
		DB.QueryRow("SELECT COUNT(*) FROM users WHERE email = ?", "admin@example.com").Scan(&count)
		assert.Equal(t, 0, count)
	})
}

func TestSignupHandler(t *testing.T) {
	t.Run("rejects signup until an admin account exists", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		payload := map[string]string{
			"email":          "user@example.com",
			"password_hash":  "pbkdf2_client_hash",
			"kdf_salt":       "random_salt_b64",
			"encrypted_key":  "encrypted_master_key_blob",
			"encrypted_data": "[]",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/signup", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)

		var count int
		DB.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
		assert.Equal(t, 0, count)
	})

	t.Run("honors the signup_enabled setting", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		authHash := "admin_hash"
		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@example.com', ?, true)", string(bcryptHash))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'key', 'data')")
		DB.Exec("UPDATE app_settings SET value = 'false' WHERE key = 'signup_enabled'")

		payload := map[string]string{
			"email":          "user@example.com",
			"password_hash":  "pbkdf2_client_hash",
			"kdf_salt":       "random_salt_b64",
			"encrypted_key":  "encrypted_master_key_blob",
			"encrypted_data": "[]",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/signup", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
	})

	t.Run("rolls back user creation when vault creation fails", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		adminHash := "admin_hash"
		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(adminHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@example.com', ?, true)", string(bcryptHash))
		DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (2, 'taken', 'taken')")

		payload := map[string]string{
			"email":         "user@example.com",
			"password_hash": "pbkdf2_client_hash",
			"kdf_salt":      "random_salt_b64",
			"encrypted_key": "encrypted_master_key_blob",
		}

		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/signup", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)

		var count int
		DB.QueryRow("SELECT COUNT(*) FROM users WHERE email = ?", "user@example.com").Scan(&count)
		assert.Equal(t, 0, count)
	})
}

func TestSetupFlow(t *testing.T) {
	t.Run("reports whether bootstrap is still required", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/check-setup", nil)
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusOK, w.Code)

		var resp map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		assert.Equal(t, true, resp["setup_required"])
		assert.Equal(t, false, resp["signup_allowed"])

		authHash := "admin_hash"
		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (email, password_hash, is_admin) VALUES (?, ?, true)", "admin@example.com", string(bcryptHash))

		w = httptest.NewRecorder()
		req, _ = http.NewRequest("GET", "/check-setup", nil)
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusOK, w.Code)

		resp = map[string]interface{}{}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		assert.Equal(t, false, resp["setup_required"])
		assert.Equal(t, true, resp["signup_allowed"])
	})

	t.Run("reflects signup being disabled after bootstrap", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		authHash := "admin_hash"
		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (email, password_hash, is_admin) VALUES (?, ?, true)", "admin@example.com", string(bcryptHash))
		DB.Exec("UPDATE app_settings SET value = 'false' WHERE key = 'signup_enabled'")

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/check-setup", nil)
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusOK, w.Code)

		var resp map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		assert.Equal(t, false, resp["setup_required"])
		assert.Equal(t, false, resp["signup_allowed"])
	})

	t.Run("returns server error for invalid stored signup flag", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		authHash := "admin_hash"
		bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
		DB.Exec("INSERT INTO users (email, password_hash, is_admin) VALUES (?, ?, true)", "admin@example.com", string(bcryptHash))
		DB.Exec("UPDATE app_settings SET value = 'not-a-bool' WHERE key = 'signup_enabled'")

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/check-setup", nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})

	t.Run("supports the initial admin to user lifecycle", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		t.Setenv("INITIAL_SETUP_KEY", "expected-setup-key")
		router := SetupRouter()

		adminPayload := map[string]string{
			"email":          "admin@example.com",
			"password_hash":  "admin_pbkdf2_hash",
			"kdf_salt":       "admin_salt_b64",
			"encrypted_key":  "admin_encrypted_master_key_blob",
			"encrypted_data": "[]",
			"setup_key":      "expected-setup-key",
		}

		adminBody, _ := json.Marshal(adminPayload)
		adminW := httptest.NewRecorder()
		adminReq, _ := http.NewRequest("POST", "/admin-signup", bytes.NewBuffer(adminBody))
		router.ServeHTTP(adminW, adminReq)
		assert.Equal(t, http.StatusCreated, adminW.Code)

		testEmail := "lifecycle@example.com"
		testAuthHash := "pbkdf2_client_hash_123"
		testSalt := "random_salt_b64"
		testEncKey := "encrypted_master_key_blob"

		signupPayload := map[string]string{
			"email":          testEmail,
			"password_hash":  testAuthHash,
			"kdf_salt":       testSalt,
			"encrypted_key":  testEncKey,
			"encrypted_data": "[]",
		}

		body, _ := json.Marshal(signupPayload)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/signup", bytes.NewBuffer(body))
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusCreated, w.Code)

		loginPayload := map[string]string{
			"email":         testEmail,
			"password_hash": testAuthHash,
		}

		bodyLogin, _ := json.Marshal(loginPayload)
		wLogin := httptest.NewRecorder()
		reqLogin, _ := http.NewRequest("POST", "/login", bytes.NewBuffer(bodyLogin))
		router.ServeHTTP(wLogin, reqLogin)
		assert.Equal(t, http.StatusOK, wLogin.Code)

		var resp map[string]interface{}
		_ = json.Unmarshal(wLogin.Body.Bytes(), &resp)
		assert.Equal(t, testEncKey, resp["encrypted_key"])
		assert.NotNil(t, resp["user_id"])
		assert.NotEmpty(t, resp["token"])
		assert.Equal(t, false, resp["is_admin"])
	})
}
