package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
)

func TestJWTHandling(t *testing.T) {
	t.Run("generated tokens preserve application claims", func(t *testing.T) {
		setTestJWTSecret(t)

		token, err := generateJWT(42, true)
		assert.NoError(t, err)

		claims, err := parseJWT(token)
		assert.NoError(t, err)
		assert.Equal(t, 42, claims.UserID)
		assert.True(t, claims.IsAdmin)
		if assert.NotNil(t, claims.ExpiresAt) && assert.NotNil(t, claims.IssuedAt) {
			assert.True(t, claims.ExpiresAt.Time.After(claims.IssuedAt.Time))
			assert.Equal(t, int64(3600), int64(claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time).Seconds()))
		}
	})

	t.Run("rejects tokens signed with the wrong secret", func(t *testing.T) {
		setTestJWTSecret(t)

		token := signTestJWT(t, tokenClaims{
			UserID:  1,
			IsAdmin: false,
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "1",
				IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
				ExpiresAt: jwt.NewNumericDate(time.Now().UTC().Add(time.Hour)),
			},
		}, "wrong-secret")

		_, err := parseJWT(token)
		assert.ErrorContains(t, err, "invalid token signature")
	})

	t.Run("rejects expired tokens", func(t *testing.T) {
		setTestJWTSecret(t)

		token := signTestJWT(t, tokenClaims{
			UserID:  1,
			IsAdmin: false,
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "1",
				IssuedAt:  jwt.NewNumericDate(time.Now().UTC().Add(-2 * time.Hour)),
				ExpiresAt: jwt.NewNumericDate(time.Now().UTC().Add(-time.Hour)),
			},
		}, "test-jwt-secret")

		_, err := parseJWT(token)
		assert.ErrorContains(t, err, "token expired")
	})

	t.Run("requires jwt secret to generate tokens", func(t *testing.T) {
		t.Setenv("JWT_SECRET", "")

		_, err := generateJWT(1, false)
		assert.ErrorContains(t, err, "JWT_SECRET is not set")
	})

	t.Run("requires jwt secret to parse tokens", func(t *testing.T) {
		t.Setenv("JWT_SECRET", "")

		_, err := parseJWT("a.b.c")
		assert.ErrorContains(t, err, "JWT_SECRET is not set")
	})
}

func TestAuthMiddleware(t *testing.T) {
	t.Run("rejects malformed bearer headers", func(t *testing.T) {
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
	})
}
