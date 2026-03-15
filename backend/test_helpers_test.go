package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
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

func signTestJWT(t *testing.T, claims tokenClaims, secret string) string {
	t.Helper()

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	assert.NoError(t, err)
	return signed
}
