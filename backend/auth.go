package main

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

const authUserClaimsKey = "auth_claims"

// AuthMiddleware validates the Authorization bearer token on incoming requests.
// If the token is valid, it stores the authenticated user's claims in the Gin
// context for downstream handlers. If the header is missing, malformed, or the
// token is invalid or expired, the request is aborted with HTTP 401.
func AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if header == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Missing authorization header"})
			return
		}

		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if token == "" || token == header {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid authorization header"})
			return
		}

		claims, err := parseJWT(token)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired token"})
			return
		}

		c.Set(authUserClaimsKey, claims)
		c.Next()
	}
}

// getAuthenticatedClaims retrieves JWT claims previously stored in the Gin
// context by AuthMiddleware. It returns false if no authenticated claims are present.
func getAuthenticatedClaims(c *gin.Context) (tokenClaims, bool) {
	value, exists := c.Get(authUserClaimsKey)
	if !exists {
		return tokenClaims{}, false
	}

	claims, ok := value.(tokenClaims)
	return claims, ok
}
