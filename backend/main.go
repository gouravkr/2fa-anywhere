// @title Go 2FA API
// @version 1.0
// @description Backend API for the Go 2FA app
// @BasePath /api/v1

package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"

	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"

	_ "2fa-backend/docs"
)

func main() {
	InitDB()
	r := gin.Default()
	allowedOrigins := allowedOriginPatterns()

	r.Use(cors.New(cors.Config{
		AllowOriginFunc: func(origin string) bool {
			return originAllowed(origin, allowedOrigins)
		},
		AllowMethods:     []string{"POST", "GET", "OPTIONS", "PUT"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
	}))

	v1 := r.Group("/api/v1")
	{
		v1.POST("/signup", SignupHandler)
		v1.GET("/salt", GetSaltHandler)
		v1.POST("/login", LoginHandler)
		v1.GET("/check-setup", CheckSetupHandler)
		v1.POST("/admin-signup", RegisterHandler)
		v1.GET("/docs/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))
	}

	authenticated := v1.Group("/")
	authenticated.Use(AuthMiddleware())
	{
		authenticated.GET("/settings", GetSettingsHandler)
		authenticated.PUT("/settings/signup", UpdateSignupSettingHandler)
		authenticated.POST("/users/demote", DemoteUserHandler)
		authenticated.POST("/users/elevate", ElevateUserHandler)
		authenticated.GET("/users", ListUsersHandler)
		authenticated.POST("/sync", UpdateVaultHandler)
		authenticated.POST("/update-security", UpdateSecurityHandler)
	}

	configureStaticFrontend(r)

	r.Run(":8081")
}

// configureStaticFrontend sets up the Gin router to serve a static frontend application if the distribution directory is found.
// It serves files from the specified directory and falls back to index.html for SPA routing.
// If the distribution directory is not found, it logs a message and does not configure static file serving.
// The distribution directory can be specified via the FRONTEND_DIST_DIR environment variable, defaulting to "../frontend/dist".
func configureStaticFrontend(r *gin.Engine) {
	distDir := os.Getenv("FRONTEND_DIST_DIR")
	if strings.TrimSpace(distDir) == "" {
		distDir = "../frontend/dist"
	}
	distDir = filepath.Clean(distDir)

	indexPath := filepath.Join(distDir, "index.html")
	if _, err := os.Stat(indexPath); err != nil {
		log.Printf("static frontend not configured: %s", indexPath)
		return
	}

	log.Printf("serving static frontend from %s", distDir)

	r.NoRoute(func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
			return
		}

		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			c.Status(http.StatusNotFound)
			return
		}

		requestPath := strings.TrimPrefix(filepath.Clean(c.Request.URL.Path), "/")
		if requestPath == "." || requestPath == "" {
			c.File(indexPath)
			return
		}

		candidatePath := filepath.Join(distDir, requestPath)
		if !strings.HasPrefix(candidatePath, distDir+string(os.PathSeparator)) && candidatePath != distDir {
			c.Status(http.StatusForbidden)
			return
		}

		if info, err := os.Stat(candidatePath); err == nil && !info.IsDir() {
			c.File(candidatePath)
			return
		}

		c.File(indexPath)
	})
}

// allowedOringPatterns reads the CORS_ALLOWED_ORIGINS environment variable and returns a slice of allowed origin patterns.
// If the variable is not set or empty, it defaults to allowing localhost origins.
// The patterns can include wildcards (e.g., http://*.example.com) to allow subdomains.
func allowedOriginPatterns() []string {
	raw := os.Getenv("CORS_ALLOWED_ORIGINS")
	if strings.TrimSpace(raw) == "" {
		return []string{"http://localhost:5173", "http://127.0.0.1:5173"}
	}

	parts := strings.Split(raw, ",")
	patterns := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			patterns = append(patterns, part)
		}
	}

	if len(patterns) == 0 {
		return []string{"http://localhost:5173", "http://127.0.0.1:5173"}
	}

	return patterns
}

// originAllowed checks if the given origin matches any of the allowed origin patterns.
// Patterns can be exact matches or include a wildcard (*) to allow subdomains (e.g., http://*.example.com).
func originAllowed(origin string, patterns []string) bool {
	for _, pattern := range patterns {
		if strings.Contains(pattern, "*") {
			prefix, suffix, _ := strings.Cut(pattern, "*")
			if strings.HasPrefix(origin, prefix) && strings.HasSuffix(origin, suffix) {
				return true
			}
			continue
		}

		if origin == pattern {
			return true
		}
	}

	return false
}
