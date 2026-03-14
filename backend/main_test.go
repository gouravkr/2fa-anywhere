package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"golang.org/x/crypto/bcrypt"

	"github.com/gin-gonic/gin"
)

func setTestJWTSecret(t *testing.T) {
	t.Helper()
	t.Setenv("JWT_SECRET", "test-jwt-secret")
}

func setupTestDB() {
	// Open a fresh in-memory database
	var err error
	DB, err = sql.Open("sqlite3", ":memory:")
	if err != nil {
		log.Fatal(err)
	}

	// Create the tables exactly as they are in your app
	// Note: You must match your actual schema here
	schema := `
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        password_hash TEXT,
        is_admin BOOLEAN DEFAULT FALSE,
        kdf_salt TEXT
    );
    CREATE TABLE vaults (
        user_id INTEGER,
        encrypted_key TEXT,
        encrypted_data TEXT,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );`
	DB.Exec(schema)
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
	authenticated.POST("/users/demote", DemoteUserHandler)
	authenticated.POST("/users/elevate", ElevateUserHandler)
	authenticated.GET("/users", ListUsersHandler)
	authenticated.POST("/sync", UpdateVaultHandler)
	authenticated.POST("/update-security", UpdateSecurityHandler)
	return r
}

func TestLoginHandler_Success(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB() // Initialize the DB first
	router := SetupRouter()

	// 1. Seed the database with a test user
	// Remember: the backend bcrypts the incoming hash,
	// so we must store a bcrypt'd version of our mock hash.
	mockAuthHash := "my_mock_pbkdf2_hash"
	hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(mockAuthHash), bcrypt.DefaultCost)

	DB.Exec("INSERT INTO users (email, password_hash) VALUES (?, ?)", "test@example.com", string(hashedPassword))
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

func TestRegisterHandler_RequiresSetupKey(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB()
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

func TestSignupHandler_RequiresAdminBootstrap(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB()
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
	setupTestDB() // Fresh in-memory DB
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

func TestCheckSetupHandler_TracksAdminExistence(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB()
	router := SetupRouter()

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/check-setup", nil)
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	assert.Equal(t, true, resp["setup_required"])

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
	setupTestDB()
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

func TestUpdateSecurity_Rollback(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB()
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
	setupTestDB()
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
	setupTestDB()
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

func TestUpdateVaultHandler_RejectsOversizedPayload(t *testing.T) {
	setupTestDB()
	t.Setenv("JWT_SECRET", "test-jwt-secret")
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
	setupTestDB()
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
	setupTestDB()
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
	setupTestDB()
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
	setupTestDB()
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

func TestDemoteUserHandler_AdminOnly(t *testing.T) {
	setTestJWTSecret(t)
	setupTestDB()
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
	setupTestDB()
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
	setupTestDB()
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
	setupTestDB()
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
