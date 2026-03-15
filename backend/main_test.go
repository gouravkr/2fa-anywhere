package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"golang.org/x/crypto/bcrypt"

	"github.com/gin-gonic/gin"
)

func setTestJWTSecret(t *testing.T) {
	t.Helper()
	t.Setenv("JWT_SECRET", "test-jwt-secret")
}

func setupTestDB(t *testing.T) {
	t.Helper()
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "auth.db")
	initDBAtPath(dbPath)
	t.Cleanup(func() {
		if DB != nil {
			_ = DB.Close()
		}
		_ = os.Remove(dbPath)
	})
}

// Helper to setup the router in test mode
func SetupRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.Default()
	r.POST("/login", LoginHandler)
	r.POST("/signup", SignupHandler)
	r.POST("/admin-signup", RegisterHandler)
	r.GET("/check-setup", CheckSetupHandler)
	authenticated := r.Group("/")
	authenticated.Use(AuthMiddleware())
	authenticated.GET("/settings", GetSettingsHandler)
	authenticated.PUT("/settings/signup", UpdateSignupSettingHandler)
	authenticated.POST("/users/demote", DemoteUserHandler)
	authenticated.POST("/users/elevate", ElevateUserHandler)
	authenticated.GET("/users", ListUsersHandler)
	authenticated.POST("/sync", UpdateVaultHandler)
	authenticated.POST("/update-security", UpdateSecurityHandler)
	return r
}

func TestLoginHandler_Success(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t) // Initialize the DB first
	router := SetupRouter()

	// 1. Seed the database with a test user
	// Remember: the backend bcrypts the incoming hash,
	// so we must store a bcrypt'd version of our mock hash.
	mockAuthHash := "my_mock_pbkdf2_hash"
	hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(mockAuthHash), bcrypt.DefaultCost)

	DB.Exec("INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)", "test@example.com", string(hashedPassword), "salt_b64")
	DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (1, 'key_blob', 'data_blob')")

	// 2. Prepare request
	mockReq := map[string]string{
		"email":         "test@example.com",
		"password_hash": mockAuthHash,
	}
	body, _ := json.Marshal(mockReq)

	// 3. Execute request
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/login", bytes.NewBuffer(body))
	router.ServeHTTP(w, req)

	// 4. Assert
	assert.Equal(t, http.StatusOK, w.Code)

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	assert.Equal(t, "key_blob", resp["encrypted_key"])
	assert.NotEmpty(t, resp["token"])
	assert.Equal(t, false, resp["is_admin"])
	assert.Equal(t, float64(3600), resp["expires_in"])
}

func TestLoginHandler_RejectsWrongPassword(t *testing.T) {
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
}

func TestLoginHandler_RejectsNonexistentUser(t *testing.T) {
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
}

func TestLoginHandler_RejectsMissingVault(t *testing.T) {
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
}

func TestRegisterHandler_RequiresSetupKey(t *testing.T) {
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
}

func TestRegisterHandler_RequiresConfiguredSetupKey(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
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
}

func TestRegisterHandler_RejectsWhenAdminAlreadyExists(t *testing.T) {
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
}

func TestRegisterHandler_RollsBackWhenVaultCreationFails(t *testing.T) {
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
}

func TestSignupHandler_RequiresAdminBootstrap(t *testing.T) {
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
}

func TestFullUserLifecycle(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t) // Fresh in-memory DB
	t.Setenv("INITIAL_SETUP_KEY", "expected-setup-key")
	router := SetupRouter()

	// --- STEP 1: CREATE ADMIN ---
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

	assert.Equal(t, http.StatusCreated, adminW.Code, "Admin signup should return 201 Created")

	// --- STEP 2: SIGNUP ---
	testEmail := "lifecycle@example.com"
	testAuthHash := "pbkdf2_client_hash_123" // In real life, this comes from engine.js
	testSalt := "random_salt_b64"
	testEncKey := "encrypted_master_key_blob"

	signupPayload := map[string]string{
		"email":          testEmail,
		"password_hash":  testAuthHash,
		"kdf_salt":       testSalt,
		"encrypted_key":  testEncKey,
		"encrypted_data": "[]", // Initial empty vault
	}

	body, _ := json.Marshal(signupPayload)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/signup", bytes.NewBuffer(body))
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusCreated, w.Code, "Signup should return 201 Created")

	// --- STEP 3: LOGIN ---
	// We use the same Email and AuthHash as above
	loginPayload := map[string]string{
		"email":         testEmail,
		"password_hash": testAuthHash,
	}

	bodyLogin, _ := json.Marshal(loginPayload)
	wLogin := httptest.NewRecorder()
	reqLogin, _ := http.NewRequest("POST", "/login", bytes.NewBuffer(bodyLogin))
	router.ServeHTTP(wLogin, reqLogin)

	// Assert Login Success
	assert.Equal(t, http.StatusOK, wLogin.Code, "Login should succeed for the signed-up user")

	// --- STEP 4: DATA INTEGRITY ---
	var resp map[string]interface{}
	json.Unmarshal(wLogin.Body.Bytes(), &resp)

	// Check if the server returned the SAME encrypted key we sent during signup
	assert.Equal(t, testEncKey, resp["encrypted_key"], "The returned key must match the signed-up key")
	assert.NotNil(t, resp["user_id"], "Response should include a user ID")
	assert.NotEmpty(t, resp["token"], "Response should include a JWT")
	assert.Equal(t, false, resp["is_admin"])

}

func TestSignupHandler_RespectsSignupEnabledSetting(t *testing.T) {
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
}

func TestCheckSetupHandler_TracksAdminExistence(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/check-setup", nil)
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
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
	json.Unmarshal(w.Body.Bytes(), &resp)
	assert.Equal(t, false, resp["setup_required"])
	assert.Equal(t, true, resp["signup_allowed"])
}

func TestCheckSetupHandler_ReflectsSignupDisabled(t *testing.T) {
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
	json.Unmarshal(w.Body.Bytes(), &resp)
	assert.Equal(t, false, resp["setup_required"])
	assert.Equal(t, false, resp["signup_allowed"])
}

func TestCheckSetupHandler_RejectsInvalidStoredBoolean(t *testing.T) {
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
}

func TestUpdateSignupSettingHandler_AdminOnly(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@example.com', ?, true)", string(bcryptHash))
	token, _ := generateJWT(1, true)

	body := bytes.NewBufferString(`{"signup_enabled":false}`)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("PUT", "/settings/signup", body)
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var stored string
	DB.QueryRow("SELECT value FROM app_settings WHERE key = 'signup_enabled'").Scan(&stored)
	assert.Equal(t, "false", stored)

	var updatedBy int
	var updatedOn string
	DB.QueryRow("SELECT updated_by, updated_on FROM app_settings WHERE key = 'signup_enabled'").Scan(&updatedBy, &updatedOn)
	assert.Equal(t, 1, updatedBy)
	assert.NotEmpty(t, updatedOn)
}

func TestGetSettingsHandler_AdminOnly(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@example.com', ?, true)", string(bcryptHash))
	DB.Exec("UPDATE app_settings SET value = 'false' WHERE key = 'signup_enabled'")
	token, _ := generateJWT(1, true)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/settings", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	assert.Equal(t, false, resp["signup_enabled"])
	setting, ok := resp["signup_setting"].(map[string]interface{})
	assert.Equal(t, true, ok)
	assert.Equal(t, "signup_enabled", setting["key"])
}

func TestGetSettingsHandler_RejectsMissingSettingsRow(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@example.com', ?, true)", string(bcryptHash))
	DB.Exec("DELETE FROM app_settings WHERE key = 'signup_enabled'")
	token, _ := generateJWT(1, true)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/settings", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestGenerateJWT_Claims(t *testing.T) {
	setTestJWTSecret(t)
	token, err := generateJWT(42, true)
	assert.NoError(t, err)

	claims, err := parseJWT(token)
	assert.NoError(t, err)
	assert.Equal(t, 42, claims.UserID)
	assert.Equal(t, true, claims.IsAdmin)
	assert.True(t, claims.Exp > claims.Iat)
	assert.Equal(t, int64(3600), claims.Exp-claims.Iat)
}

func TestUpdateSecurity(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	// Seed: User with 'old_pass'
	oldHash := "old_pbkdf2_hash"
	bcryptOld, _ := bcrypt.GenerateFromPassword([]byte(oldHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'u@test.com', ?)", string(bcryptOld))
	DB.Exec("INSERT INTO vaults (user_id, encrypted_key) VALUES (1, 'old_key_blob')")
	token, _ := generateJWT(1, false)

	// Request: Change to 'new_pass' and 'new_key_blob'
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

	// Verify DB update
	var updatedKey string
	DB.QueryRow("SELECT encrypted_key FROM vaults WHERE user_id = 1").Scan(&updatedKey)
	assert.Equal(t, "new_key_blob", updatedKey)
}

func TestUpdateSecurity_RejectsWrongOldPassword(t *testing.T) {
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
}

func TestUpdateSecurity_RequiresJWT(t *testing.T) {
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
}

func TestUpdateSecurity_UpdatesEncryptedDataWhenProvided(t *testing.T) {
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
}

func TestUpdateSecurity_Rollback(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	// 1. Seed: User with 'initial_pass'
	initialPass := "initial_pbkdf2_hash"
	bcryptInitial, _ := bcrypt.GenerateFromPassword([]byte(initialPass), bcrypt.DefaultCost)
	// We intentionally set ID to 1
	DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'rollback@test.com', ?)", string(bcryptInitial))
	token, _ := generateJWT(1, false)

	// 2. We do NOT create a vault entry for user 1, or we delete it.
	// In our handler, the update query for vaults will execute,
	// but if we modified the handler to check 'rowsAffected', we could trigger an error.

	// ALTERNATIVE: Let's make the Vault update fail by trying to set a
	// column that doesn't exist or violating a constraint.
	// For this test, let's temporarily drop the vaults table mid-test!
	_, err := DB.Exec("DROP TABLE vaults")
	assert.NoError(t, err)

	// 3. Attempt update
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

	// 4. Assertions
	// The handler should return an error because the vault update failed
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	// 5. THE CRITICAL CHECK: Did the user password change?
	var currentHash string
	DB.QueryRow("SELECT password_hash FROM users WHERE email = ?", "rollback@test.com").Scan(&currentHash)

	// It should still be the INITIAL password because the transaction rolled back
	err = bcrypt.CompareHashAndPassword([]byte(currentHash), []byte(initialPass))
	assert.NoError(t, err, "The password should NOT have been updated due to rollback")
}

func TestUpdateVaultHandler_UsesTokenUserID(t *testing.T) {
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
}

func TestUpdateVaultHandler_RequiresJWT(t *testing.T) {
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
}

func TestSignupHandler_RollsBackWhenVaultCreationFails(t *testing.T) {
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
}

func TestUpdateVaultHandler_RejectsOversizedPayload(t *testing.T) {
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
}

func TestListUsersHandler_AdminOnly(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@test.com', ?, true)", string(bcryptHash))
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (2, 'user@test.com', ?, false)", string(bcryptHash))

	token, _ := generateJWT(1, true)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/users", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var resp struct {
		Users []UserListItem `json:"users"`
	}
	err := json.Unmarshal(w.Body.Bytes(), &resp)
	assert.NoError(t, err)
	assert.Len(t, resp.Users, 2)
	assert.Equal(t, UserListItem{ID: 1, Email: "admin@test.com", IsAdmin: true}, resp.Users[0])
	assert.Equal(t, UserListItem{ID: 2, Email: "user@test.com", IsAdmin: false}, resp.Users[1])
}

func TestListUsersHandler_RejectsNonAdmin(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "user_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'user@test.com', ?, false)", string(bcryptHash))

	token, _ := generateJWT(1, false)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/users", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestElevateUserHandler_AdminOnly(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@test.com', ?, true)", string(bcryptHash))
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (2, 'user@test.com', ?, false)", string(bcryptHash))

	token, _ := generateJWT(1, true)
	body, _ := json.Marshal(map[string]int{"user_id": 2})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/elevate", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var isAdmin bool
	err := DB.QueryRow("SELECT is_admin FROM users WHERE id = 2").Scan(&isAdmin)
	assert.NoError(t, err)
	assert.Equal(t, true, isAdmin)
}

func TestElevateUserHandler_RejectsNonAdmin(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "user_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'user@test.com', ?, false)", string(bcryptHash))
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (2, 'target@test.com', ?, false)", string(bcryptHash))

	token, _ := generateJWT(1, false)
	body, _ := json.Marshal(map[string]int{"user_id": 2})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/elevate", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)

	var isAdmin bool
	err := DB.QueryRow("SELECT is_admin FROM users WHERE id = 2").Scan(&isAdmin)
	assert.NoError(t, err)
	assert.Equal(t, false, isAdmin)
}

func TestElevateUserHandler_RejectsNonexistentUser(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@test.com', ?, true)", string(bcryptHash))

	token, _ := generateJWT(1, true)
	body, _ := json.Marshal(map[string]int{"user_id": 999})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/elevate", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestElevateUserHandler_RejectsMalformedBody(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@test.com', ?, true)", string(bcryptHash))

	token, _ := generateJWT(1, true)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/elevate", strings.NewReader(`{"user_id":`))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDemoteUserHandler_AdminOnly(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'super@test.com', ?, true)", string(bcryptHash))
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (2, 'admin@test.com', ?, true)", string(bcryptHash))

	token, _ := generateJWT(1, true)
	body, _ := json.Marshal(map[string]int{"user_id": 2})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/demote", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var isAdmin bool
	err := DB.QueryRow("SELECT is_admin FROM users WHERE id = 2").Scan(&isAdmin)
	assert.NoError(t, err)
	assert.Equal(t, false, isAdmin)
}

func TestDemoteUserHandler_RejectsNonAdminTarget(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@test.com', ?, true)", string(bcryptHash))
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (2, 'user@test.com', ?, false)", string(bcryptHash))

	token, _ := generateJWT(1, true)
	body, _ := json.Marshal(map[string]int{"user_id": 2})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/demote", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDemoteUserHandler_RejectsSelfDemotion(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (2, 'admin@test.com', ?, true)", string(bcryptHash))

	token, _ := generateJWT(2, true)
	body, _ := json.Marshal(map[string]int{"user_id": 2})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/demote", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestDemoteUserHandler_ProtectsSuperAdmin(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'super@test.com', ?, true)", string(bcryptHash))
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (2, 'admin@test.com', ?, true)", string(bcryptHash))

	token, _ := generateJWT(2, true)
	body, _ := json.Marshal(map[string]int{"user_id": 1})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/demote", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)

	var isAdmin bool
	err := DB.QueryRow("SELECT is_admin FROM users WHERE id = 1").Scan(&isAdmin)
	assert.NoError(t, err)
	assert.Equal(t, true, isAdmin)
}

func TestDemoteUserHandler_RejectsNonexistentUser(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@test.com', ?, true)", string(bcryptHash))

	token, _ := generateJWT(1, true)
	body, _ := json.Marshal(map[string]int{"user_id": 999})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/demote", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestDemoteUserHandler_RejectsMalformedBody(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@test.com', ?, true)", string(bcryptHash))

	token, _ := generateJWT(1, true)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/users/demote", strings.NewReader(`{"user_id":`))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestUpdateSignupSettingHandler_RejectsMissingJWT(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	body := bytes.NewBufferString(`{"signup_enabled":false}`)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("PUT", "/settings/signup", body)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestUpdateSignupSettingHandler_RejectsNonAdmin(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "user_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'user@example.com', ?, false)", string(bcryptHash))
	token, _ := generateJWT(1, false)

	body := bytes.NewBufferString(`{"signup_enabled":false}`)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("PUT", "/settings/signup", body)
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestUpdateSignupSettingHandler_RejectsMalformedJSON(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@example.com', ?, true)", string(bcryptHash))
	token, _ := generateJWT(1, true)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("PUT", "/settings/signup", strings.NewReader(`{"signup_enabled":`))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestUpdateSignupSettingHandler_RejectsOmittedField(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	authHash := "admin_hash"
	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(authHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash, is_admin) VALUES (1, 'admin@example.com', ?, true)", string(bcryptHash))
	token, _ := generateJWT(1, true)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("PUT", "/settings/signup", bytes.NewBufferString(`{}`))
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)

	var stored string
	DB.QueryRow("SELECT value FROM app_settings WHERE key = 'signup_enabled'").Scan(&stored)
	assert.Equal(t, "true", stored)
}

func signTestJWT(t *testing.T, claims tokenClaims, secret string) string {
	t.Helper()

	headerJSON, err := json.Marshal(map[string]string{
		"alg": "HS256",
		"typ": "JWT",
	})
	assert.NoError(t, err)

	claimsJSON, err := json.Marshal(claims)
	assert.NoError(t, err)

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	unsignedToken := encodedHeader + "." + encodedClaims

	mac := hmac.New(sha256.New, []byte(secret))
	_, err = mac.Write([]byte(unsignedToken))
	assert.NoError(t, err)

	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return unsignedToken + "." + signature
}

func TestParseJWT_RejectsInvalidSignature(t *testing.T) {
	setTestJWTSecret(t)

	token := signTestJWT(t, tokenClaims{
		Sub:     "1",
		UserID:  1,
		IsAdmin: false,
		Iat:     time.Now().UTC().Unix(),
		Exp:     time.Now().UTC().Add(time.Hour).Unix(),
	}, "wrong-secret")

	_, err := parseJWT(token)
	assert.ErrorContains(t, err, "invalid token signature")
}

func TestParseJWT_RejectsExpiredToken(t *testing.T) {
	setTestJWTSecret(t)

	token := signTestJWT(t, tokenClaims{
		Sub:     "1",
		UserID:  1,
		IsAdmin: false,
		Iat:     time.Now().UTC().Add(-2 * time.Hour).Unix(),
		Exp:     time.Now().UTC().Add(-time.Hour).Unix(),
	}, "test-jwt-secret")

	_, err := parseJWT(token)
	assert.ErrorContains(t, err, "token expired")
}

func TestAuthMiddleware_RejectsMalformedBearerHeader(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB(t)
	router := SetupRouter()

	payload := map[string]interface{}{
		"encrypted_data": "data",
	}

	body, _ := json.Marshal(payload)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/sync", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Token abc")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestGenerateJWT_RequiresSecret(t *testing.T) {
	t.Setenv("JWT_SECRET", "")

	_, err := generateJWT(1, false)
	assert.ErrorContains(t, err, "JWT_SECRET is not set")
}

func TestParseJWT_RequiresSecret(t *testing.T) {
	t.Setenv("JWT_SECRET", "")

	_, err := parseJWT("a.b.c")
	assert.ErrorContains(t, err, "JWT_SECRET is not set")
}
