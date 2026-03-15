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

	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:5173"}, // Vue's default port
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
