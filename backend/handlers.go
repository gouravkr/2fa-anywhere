package main

import (
	"database/sql"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

type SignupReq struct {
	Email        string `json:"email" binding:"required"`
	PasswordHash string `json:"password_hash" binding:"required"` // Hashed by frontend
	KdfSalt      string `json:"kdf_salt" binding:"required"`
	EncryptedKey string `json:"encrypted_key" binding:"required"`
	SetupKey     string `json:"setup_key"`
}

type SecurityUpdateRequest struct {
	Email            string  `json:"email"`
	OldPasswordHash  string  `json:"old_password_hash" binding:"required"` // To verify identity
	NewPasswordHash  string  `json:"new_password_hash" binding:"required"` // New auth hash
	NewKdfSalt       string  `json:"new_kdf_salt" binding:"required"`      // New salt for new password
	NewEncryptedKey  string  `json:"new_encrypted_key" binding:"required"` // Re-wrapped master key
	NewEncryptedData *string `json:"new_encrypted_data"`                   // Optional: only if rotated
}

type UserListItem struct {
	ID      int    `json:"id"`
	Email   string `json:"email"`
	IsAdmin bool   `json:"is_admin"`
}

type AppSettingResponse struct {
	Key       string  `json:"key"`
	Value     string  `json:"value"`
	UpdatedBy *int    `json:"updated_by"`
	UpdatedOn *string `json:"updated_on"`
}

const maxSyncRequestBytes int64 = 50 * 1024 * 1024

func adminExists() (bool, error) {
	var count int
	err := DB.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin = true").Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func isSignupEnabled() (bool, error) {
	var raw string
	err := DB.QueryRow("SELECT value FROM app_settings WHERE key = 'signup_enabled'").Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		return false, err
	}

	enabled, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, err
	}
	return enabled, nil
}

func setSignupEnabled(enabled bool, updatedBy int) error {
	_, err := DB.Exec(
		`INSERT INTO app_settings (key, value, updated_by, updated_on)
		 VALUES ('signup_enabled', ?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT(key) DO UPDATE SET
		   value = excluded.value,
		   updated_by = excluded.updated_by,
		   updated_on = CURRENT_TIMESTAMP`,
		strconv.FormatBool(enabled),
		updatedBy,
	)
	return err
}

func getSignupSetting() (AppSettingResponse, error) {
	var setting AppSettingResponse
	var updatedBy sql.NullInt64
	var updatedOn sql.NullString

	err := DB.QueryRow(
		"SELECT key, value, updated_by, updated_on FROM app_settings WHERE key = 'signup_enabled'",
	).Scan(&setting.Key, &setting.Value, &updatedBy, &updatedOn)
	if err != nil {
		return setting, err
	}

	if updatedBy.Valid {
		value := int(updatedBy.Int64)
		setting.UpdatedBy = &value
	}
	if updatedOn.Valid {
		value := updatedOn.String
		setting.UpdatedOn = &value
	}

	return setting, nil
}

// signUp godoc
// @Summary Create a new user
// @Description Creates a new user account
// @Tags auth
// @Accept json
// @Produce json
// @Param request body object true "Signup payload"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Router /api/v1/signup [post]
func SignupHandler(c *gin.Context) {
	hasAdmin, err := adminExists()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	if !hasAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "Signup is disabled until an admin account is created."})
		return
	}
	signupEnabled, err := isSignupEnabled()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	if !signupEnabled {
		c.JSON(http.StatusForbidden, gin.H{"error": "Signup is currently disabled by the administrator."})
		return
	}

	var req SignupReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	serverHash, _ := bcrypt.GenerateFromPassword([]byte(req.PasswordHash), bcrypt.DefaultCost)

	tx, err := DB.Begin()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}

	// Insert User
	res, err := tx.Exec("INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)",
		req.Email, string(serverHash), req.KdfSalt)
	if err != nil {
		tx.Rollback()
		c.JSON(http.StatusConflict, gin.H{"error": "User already exists"})
		return
	}

	userID, _ := res.LastInsertId()

	// Create empty Vault with the Encrypted Master Key
	_, err = tx.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (?, ?, ?)",
		userID, req.EncryptedKey, "")
	if err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create vault"})
		return
	}

	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create account"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"message": "Account created"})
}

// GetSaltHandler godoc
// @Summary Get KDF salt for a user
// @Description Retrieves the KDF salt for a given email, used in client-side password hashing
// @Tags auth
// @Accept json
// @Produce json
// @Param email query string true "User email"
// @Success 200 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Router /api/v1/salt [get]
func GetSaltHandler(c *gin.Context) {
	email := c.Query("email")
	var salt string
	err := DB.QueryRow("SELECT kdf_salt FROM users WHERE email = ?", email).Scan(&salt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"kdf_salt": salt})
}

// LoginHandler godoc
// @Summary Login user
// @Description Authenticates a user and returns vault data plus JWT
// @Tags auth
// @Accept json
// @Produce json
// @Param request body object true "Login payload"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Router /api/v1/login [post]
func LoginHandler(c *gin.Context) {
	var req struct {
		Email        string `json:"email"`
		PasswordHash string `json:"password_hash"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var userID int
	var dbHash string
	var isAdmin bool
	err := DB.QueryRow("SELECT id, password_hash, is_admin FROM users WHERE email = ?", req.Email).Scan(&userID, &dbHash, &isAdmin)

	if err != nil || bcrypt.CompareHashAndPassword([]byte(dbHash), []byte(req.PasswordHash)) != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}

	// Fetch Vault Data
	var v Vault
	if err := DB.QueryRow("SELECT v.encrypted_key, v.encrypted_data, u.kdf_salt FROM vaults v join users u on v.user_id = u.id WHERE user_id = ?", userID).Scan(&v.EncryptedKey, &v.EncryptedData, &v.KdfSalt); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Vault not found"})
		return
	}

	token, err := generateJWT(userID, isAdmin)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":        "Login successful",
		"encrypted_key":  v.EncryptedKey,
		"encrypted_data": v.EncryptedData,
		"salt":           v.KdfSalt,
		"token":          token,
		"expires_in":     int(defaultJWTValidity / time.Second),
		"is_admin":       isAdmin,
		"user_id":        userID,
	})
}

// UpdateVaultHandler godoc
// @Summary Update vault data
// @Description Updates the encrypted vault data for the authenticated user
// @Tags vault
// @Accept json
// @Produce json
// @Param request body object true "Vault update payload"
// @Success 200 {object} map[string]string
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Router /api/v1/sync [post]
func UpdateVaultHandler(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxSyncRequestBytes)

	var req struct {
		UserID        int    `json:"user_id"`
		EncryptedData string `json:"encrypted_data" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if strings.Contains(err.Error(), "http: request body too large") {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Sync payload exceeds 50 MB limit"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	claims, ok := getAuthenticatedClaims(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return
	}

	result, err := DB.Exec("UPDATE vaults SET encrypted_data = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?",
		req.EncryptedData, claims.UserID)

	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to sync data"})
		return
	}
	rows, err := result.RowsAffected()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to verify sync result"})
		return
	}
	if rows == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Vault not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Vault synced successfully"})
}

// UpdateSecurityHandler godoc
// @Summary Update user security settings
// @Description Updates the user's password and re-wraps the master key. Requires old password for verification.
// @Tags auth
// @Accept json
// @Produce json
// @Param request body object true "Security update payload"
// @Success 200 {object} map[string]string
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Router /api/v1/update-security [post]
func UpdateSecurityHandler(c *gin.Context) {
	var req SecurityUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	claims, ok := getAuthenticatedClaims(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return
	}

	// 1. Verify Old Password
	var dbHash string
	err := DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", claims.UserID).Scan(&dbHash)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "User not found"})
		return
	}

	// Compare stored bcrypt hash with incoming old_password_hash
	if err := bcrypt.CompareHashAndPassword([]byte(dbHash), []byte(req.OldPasswordHash)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Password authentication failed"})
		return
	}

	// 2. Start Transaction
	tx, err := DB.Begin()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}

	// 3. Update User (New Password Hash & New Salt)
	newBcryptHash, _ := bcrypt.GenerateFromPassword([]byte(req.NewPasswordHash), bcrypt.DefaultCost)
	_, err = tx.Exec("UPDATE users SET password_hash = ?, kdf_salt = ? WHERE id = ?",
		string(newBcryptHash), req.NewKdfSalt, claims.UserID)
	if err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update user"})
		return
	}

	// 4. Update Vault (New Encrypted Key)
	// If NewEncryptedData is provided, update that too; otherwise, just the key.
	if req.NewEncryptedData != nil {
		_, err = tx.Exec("UPDATE vaults SET encrypted_key = ?, encrypted_data = ? WHERE user_id = ?",
			req.NewEncryptedKey, *req.NewEncryptedData, claims.UserID)
	} else {
		_, err = tx.Exec("UPDATE vaults SET encrypted_key = ? WHERE user_id = ?",
			req.NewEncryptedKey, claims.UserID)
	}

	if err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update vault"})
		return
	}

	// 5. Finalize
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Commit failed"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Security settings updated successfully"})
}

// ListUsersHandler godoc
// @Summary List all users
// @Description Retrieves a list of all user accounts (admin only)
// @Tags admin
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]string
// @Failure 403 {object} map[string]string
// @Router /api/v1/users [get]
func ListUsersHandler(c *gin.Context) {
	_, status, err := requireAdminClaims(c)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	rows, err := DB.Query("SELECT id, email, is_admin FROM users ORDER BY id ASC")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch users"})
		return
	}
	defer rows.Close()

	users := make([]UserListItem, 0)
	for rows.Next() {
		var user UserListItem
		if err := rows.Scan(&user.ID, &user.Email, &user.IsAdmin); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read users"})
			return
		}
		users = append(users, user)
	}

	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to iterate users"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"users": users})
}

// ElevateUserHandler godoc
// @Summary Elevate a user to admin
// @Description Grants admin privileges to a user (admin only)
// @Tags admin
// @Accept json
// @Produce json
// @Param request body object true "User ID to elevate"
// @Success 200 {object} map[string]string
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 403 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Router /api/v1/users/elevate [post]
func ElevateUserHandler(c *gin.Context) {
	_, status, err := requireAdminClaims(c)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	var req struct {
		UserID int `json:"user_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.UserID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	result, err := DB.Exec("UPDATE users SET is_admin = true WHERE id = ?", req.UserID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to elevate user"})
		return
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to verify elevate result"})
		return
	}
	if rowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "User elevated successfully"})
}

// DemoteUserHandler godoc
// @Summary Demote an admin user
// @Description Revokes admin privileges from a user (admin only)
// @Tags admin
// @Accept json
// @Produce json
// @Param request body object true "User ID to demote"
// @Success 200 {object} map[string]string
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 403 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Router /api/v1/users/demote [post]
func DemoteUserHandler(c *gin.Context) {
	claims, status, err := requireAdminClaims(c)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	var req struct {
		UserID int `json:"user_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.UserID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}
	if req.UserID == claims.UserID {
		c.JSON(http.StatusForbidden, gin.H{"error": "Admins cannot demote themselves"})
		return
	}
	if req.UserID == 1 && claims.UserID != 1 {
		c.JSON(http.StatusForbidden, gin.H{"error": "Super admin cannot be demoted by other admins"})
		return
	}

	var targetIsAdmin bool
	err = DB.QueryRow("SELECT is_admin FROM users WHERE id = ?", req.UserID).Scan(&targetIsAdmin)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}
	if !targetIsAdmin {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Only admin users can be demoted"})
		return
	}

	result, err := DB.Exec("UPDATE users SET is_admin = false WHERE id = ?", req.UserID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to demote user"})
		return
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to verify demote result"})
		return
	}
	if rowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "User demoted successfully"})
}

func requireAdminClaims(c *gin.Context) (tokenClaims, int, error) {
	claims, ok := getAuthenticatedClaims(c)
	if !ok {
		return tokenClaims{}, http.StatusUnauthorized, errors.New("Unauthorized")
	}

	var isAdmin bool
	err := DB.QueryRow("SELECT is_admin FROM users WHERE id = ?", claims.UserID).Scan(&isAdmin)
	if err != nil {
		return tokenClaims{}, http.StatusUnauthorized, errors.New("User not found")
	}
	if !isAdmin {
		return tokenClaims{}, http.StatusForbidden, errors.New("Admin access required")
	}

	return claims, http.StatusOK, nil
}

// GetSettingsHandler godoc
// @Summary Get application settings
// @Description Retrieves current application settings (admin only)
// @Tags admin
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]string
// @Failure 403 {object} map[string]string
// @Router /api/v1/settings [get]
func GetSettingsHandler(c *gin.Context) {
	_, status, err := requireAdminClaims(c)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	signupSetting, err := getSignupSetting()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch settings"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"signup_enabled": signupSetting.Value == "true",
		"signup_setting": signupSetting,
	})
}

func UpdateSignupSettingHandler(c *gin.Context) {
	claims, status, err := requireAdminClaims(c)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	var req struct {
		SignupEnabled *bool `json:"signup_enabled" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := setSignupEnabled(*req.SignupEnabled, claims.UserID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update settings"})
		return
	}

	signupSetting, err := getSignupSetting()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch updated settings"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"signup_enabled": *req.SignupEnabled,
		"signup_setting": signupSetting,
	})
}

// CheckSetupHandler godoc
// @Summary Check if initial setup is required
// @Description Determines if an admin account exists and if signup is allowed, used to guide frontend setup flow
// @Tags auth
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 500 {object} map[string]string
// @Router /api/v1/check-setup [get]
func CheckSetupHandler(c *gin.Context) {
	hasAdmin, err := adminExists()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	signupEnabled, err := isSignupEnabled()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"setup_required": !hasAdmin,
		"signup_allowed": hasAdmin && signupEnabled,
	})
}

// RegisterHandler godoc
// @Summary Register initial admin user
// @Description Creates the first admin account using a one-time setup key. This endpoint is only accessible if no admin exists.
// @Tags auth
// @Accept json
// @Produce json
// @Param request body object true "Admin registration payload"
// @Success 201 {object} map[string]interface{}
// @Failure 400 {object} map[string]string
// @Failure 403 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /api/v1/admin-signup [post]
func RegisterHandler(c *gin.Context) {
	var req SignupReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	expectedSetupKey := strings.TrimSpace(os.Getenv("INITIAL_SETUP_KEY"))
	if expectedSetupKey == "" {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Initial setup key is not configured"})
		return
	}
	if strings.TrimSpace(req.SetupKey) != expectedSetupKey {
		c.JSON(http.StatusForbidden, gin.H{"error": "Invalid initial setup key"})
		return
	}

	conn, err := DB.Conn(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	defer conn.Close()

	if _, err := conn.ExecContext(c.Request.Context(), "BEGIN IMMEDIATE"); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to lock setup transaction"})
		return
	}

	committed := false
	defer func() {
		if committed {
			return
		}
		_, _ = conn.ExecContext(c.Request.Context(), "ROLLBACK")
	}()

	// Re-check setup state under the write lock so only one request can win.
	var count int
	if err := conn.QueryRowContext(c.Request.Context(), "SELECT COUNT(*) FROM users WHERE is_admin = true").Scan(&count); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	if count > 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "Registration is disabled. Admin already exists."})
		return
	}

	serverHash, _ := bcrypt.GenerateFromPassword([]byte(req.PasswordHash), bcrypt.DefaultCost)

	// Insert User
	res, err := conn.ExecContext(c.Request.Context(), "INSERT INTO users (email, password_hash, kdf_salt, is_admin) VALUES (?, ?, ?, true)",
		req.Email, string(serverHash), req.KdfSalt)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "User already exists"})
		return
	}

	userID, _ := res.LastInsertId()

	// Create empty Vault with the Encrypted Master Key
	_, err = conn.ExecContext(c.Request.Context(), "INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (?, ?, ?)",
		userID, req.EncryptedKey, "")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create admin vault"})
		return
	}

	if _, err := conn.ExecContext(c.Request.Context(), "COMMIT"); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to finalize admin setup"})
		return
	}
	committed = true

	c.JSON(http.StatusCreated, gin.H{"message": "Account created"})
}
