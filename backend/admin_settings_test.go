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

func TestSettingsHandlers(t *testing.T) {
	t.Run("admin can update signup setting and audit fields", func(t *testing.T) {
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
	})

	t.Run("admin can fetch current settings", func(t *testing.T) {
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
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		assert.Equal(t, false, resp["signup_enabled"])
		setting, ok := resp["signup_setting"].(map[string]interface{})
		assert.True(t, ok)
		assert.Equal(t, "signup_enabled", setting["key"])
	})

	t.Run("returns server error when signup setting row is missing", func(t *testing.T) {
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
	})

	t.Run("rejects missing jwt when updating signup setting", func(t *testing.T) {
		setTestJWTSecret(t)
		setupTestDB(t)
		router := SetupRouter()

		body := bytes.NewBufferString(`{"signup_enabled":false}`)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("PUT", "/settings/signup", body)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("rejects non-admin updates to signup setting", func(t *testing.T) {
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
	})

	t.Run("rejects malformed signup setting payload", func(t *testing.T) {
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
	})

	t.Run("rejects signup setting update when required field is omitted", func(t *testing.T) {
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
	})
}

func TestListUsersHandler(t *testing.T) {
	t.Run("admin can list users", func(t *testing.T) {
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
	})

	t.Run("rejects non-admin users", func(t *testing.T) {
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
	})
}

func TestElevateUserHandler(t *testing.T) {
	t.Run("admin can elevate another user", func(t *testing.T) {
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
		assert.True(t, isAdmin)
	})

	t.Run("rejects elevation by a non-admin", func(t *testing.T) {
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
		assert.False(t, isAdmin)
	})

	t.Run("returns not found for a nonexistent target user", func(t *testing.T) {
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
	})

	t.Run("rejects malformed request bodies", func(t *testing.T) {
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
	})
}

func TestDemoteUserHandler(t *testing.T) {
	t.Run("admin can demote another admin", func(t *testing.T) {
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
		assert.False(t, isAdmin)
	})

	t.Run("rejects demotion of a non-admin target", func(t *testing.T) {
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
	})

	t.Run("rejects self demotion", func(t *testing.T) {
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
	})

	t.Run("protects the super admin account from demotion", func(t *testing.T) {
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
		assert.True(t, isAdmin)
	})

	t.Run("returns not found for a nonexistent target user", func(t *testing.T) {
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
	})

	t.Run("rejects malformed request bodies", func(t *testing.T) {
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
	})
}
