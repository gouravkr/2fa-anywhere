package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"golang.org/x/crypto/bcrypt"

	"github.com/gin-gonic/gin"
)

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
        kdf_salt TEXT
    );
    CREATE TABLE vaults (
        user_id INTEGER,
        encrypted_key TEXT,
        encrypted_data TEXT
    );`
	DB.Exec(schema)
}

// Helper to setup the router in test mode
func SetupRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.Default()
	r.POST("/login", LoginHandler)
	r.POST("/signup", SignupHandler)
	return r
}

func TestLoginHandler_Success(t *testing.T) {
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
}

func TestFullUserLifecycle(t *testing.T) {
	setupTestDB() // Fresh in-memory DB
	router := SetupRouter()

	// --- STEP 1: SIGNUP ---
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

	// --- STEP 2: LOGIN ---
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

	// --- STEP 3: DATA INTEGRITY ---
	var resp map[string]interface{}
	json.Unmarshal(wLogin.Body.Bytes(), &resp)

	// Check if the server returned the SAME encrypted key we sent during signup
	assert.Equal(t, testEncKey, resp["encrypted_key"], "The returned key must match the signed-up key")
	assert.NotNil(t, resp["user_id"], "Response should include a user ID")

}

func TestUpdateSecurity(t *testing.T) {
	setupTestDB()
	router := SetupRouter()
	router.POST("/update-security", UpdateSecurityHandler)

	// Seed: User with 'old_pass'
	oldHash := "old_pbkdf2_hash"
	bcryptOld, _ := bcrypt.GenerateFromPassword([]byte(oldHash), bcrypt.DefaultCost)
	DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'u@test.com', ?)", string(bcryptOld))
	DB.Exec("INSERT INTO vaults (user_id, encrypted_key) VALUES (1, 'old_key_blob')")

	// Request: Change to 'new_pass' and 'new_key_blob'
	payload := SecurityUpdateRequest{
		Email:           "u@test.com",
		OldPasswordHash: oldHash,
		NewPasswordHash: "new_pbkdf2_hash",
		NewKdfSalt:      "new_salt",
		NewEncryptedKey: "new_key_blob",
	}

	body, _ := json.Marshal(payload)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/update-security", bytes.NewBuffer(body))
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	// Verify DB update
	var updatedKey string
	DB.QueryRow("SELECT encrypted_key FROM vaults WHERE user_id = 1").Scan(&updatedKey)
	assert.Equal(t, "new_key_blob", updatedKey)
}

func TestUpdateSecurity_Rollback(t *testing.T) {
	setupTestDB()
	router := SetupRouter()
	router.POST("/update-security", UpdateSecurityHandler)

	// 1. Seed: User with 'initial_pass'
	initialPass := "initial_pbkdf2_hash"
	bcryptInitial, _ := bcrypt.GenerateFromPassword([]byte(initialPass), bcrypt.DefaultCost)
	// We intentionally set ID to 1
	DB.Exec("INSERT INTO users (id, email, password_hash) VALUES (1, 'rollback@test.com', ?)", string(bcryptInitial))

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
