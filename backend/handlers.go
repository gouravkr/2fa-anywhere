package main

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

type SignupReq struct {
	Email        string `json:"email" binding:"required"`
	PasswordHash string `json:"password_hash" binding:"required"` // Hashed by frontend
	KdfSalt      string `json:"kdf_salt" binding:"required"`
	EncryptedKey string `json:"encrypted_key" binding:"required"`
}

func SignupHandler(c *gin.Context) {
	var req SignupReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	serverHash, _ := bcrypt.GenerateFromPassword([]byte(req.PasswordHash), bcrypt.DefaultCost)

	// Insert User
	res, err := DB.Exec("INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)",
		req.Email, string(serverHash), req.KdfSalt)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "User already exists"})
		return
	}

	userID, _ := res.LastInsertId()

	// Create empty Vault with the Encrypted Master Key
	_, err = DB.Exec("INSERT INTO vaults (user_id, encrypted_key, encrypted_data) VALUES (?, ?, ?)",
		userID, req.EncryptedKey, "")

	c.JSON(http.StatusCreated, gin.H{"message": "Account created"})
}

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

func LoginHandler(c *gin.Context) {
	var req struct {
		Email        string `json:"email"`
		PasswordHash string `json:"password_hash"`
	}
	c.ShouldBindJSON(&req)

	fmt.Printf("Received %s: %s\n", req.Email, req.PasswordHash)
	var userID int
	var dbHash string
	err := DB.QueryRow("SELECT id, password_hash FROM users WHERE email = ?", req.Email).Scan(&userID, &dbHash)

	if err != nil || bcrypt.CompareHashAndPassword([]byte(dbHash), []byte(req.PasswordHash)) != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}

	// Fetch Vault Data
	var v Vault
	DB.QueryRow("SELECT encrypted_key, encrypted_data FROM vaults WHERE user_id = ?", userID).Scan(&v.EncryptedKey, &v.EncryptedData)

	c.JSON(http.StatusOK, gin.H{
		"message":        "Login successful",
		"encrypted_key":  v.EncryptedKey,
		"encrypted_data": v.EncryptedData,
		// In a real app, you'd generate a JWT here
		"user_id": userID,
	})
}

func UpdateVaultHandler(c *gin.Context) {
	var req struct {
		UserID        int    `json:"user_id"`
		EncryptedData string `json:"encrypted_data"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	_, err := DB.Exec("UPDATE vaults SET encrypted_data = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?",
		req.EncryptedData, req.UserID)

	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to sync data"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Vault synced successfully"})
}
