package main

import (
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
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
	}

	authenticated := v1.Group("/")
	authenticated.Use(AuthMiddleware())
	{
		authenticated.POST("/users/demote", DemoteUserHandler)
		authenticated.POST("/users/elevate", ElevateUserHandler)
		authenticated.GET("/users", ListUsersHandler)
		authenticated.POST("/sync", UpdateVaultHandler)
		authenticated.POST("/update-security", UpdateSecurityHandler)
	}

	r.Run(":8081")
}
