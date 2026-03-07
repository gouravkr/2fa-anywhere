package main

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

const authUserClaimsKey = "auth_claims"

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

func getAuthenticatedClaims(c *gin.Context) (tokenClaims, bool) {
	value, exists := c.Get(authUserClaimsKey)
	if !exists {
		return tokenClaims{}, false
	}

	claims, ok := value.(tokenClaims)
	return claims, ok
}
