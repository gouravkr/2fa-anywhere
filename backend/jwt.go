package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"
)

const (
	defaultJWTValidity = 60 * time.Minute
)

type tokenClaims struct {
	Sub     string `json:"sub"`
	UserID  int    `json:"user_id"`
	IsAdmin bool   `json:"is_admin"`
	Exp     int64  `json:"exp"`
	Iat     int64  `json:"iat"`
}

func generateJWT(userID int, isAdmin bool) (string, error) {
	now := time.Now().UTC()
	claims := tokenClaims{
		Sub:     strconv.Itoa(userID),
		UserID:  userID,
		IsAdmin: isAdmin,
		Exp:     now.Add(defaultJWTValidity).Unix(),
		Iat:     now.Unix(),
	}

	headerJSON, err := json.Marshal(map[string]string{
		"alg": "HS256",
		"typ": "JWT",
	})
	if err != nil {
		return "", err
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	unsignedToken := encodedHeader + "." + encodedClaims

	secret, err := getJWTSecret()
	if err != nil {
		return "", err
	}

	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := mac.Write([]byte(unsignedToken)); err != nil {
		return "", err
	}

	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return unsignedToken + "." + signature, nil
}

func getJWTSecret() (string, error) {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		return "", errors.New("JWT_SECRET is not set")
	}
	return secret, nil
}

func parseJWT(token string) (tokenClaims, error) {
	var claims tokenClaims

	parts := splitToken(token)
	if len(parts) != 3 {
		return claims, errors.New("invalid token format")
	}

	secret, err := getJWTSecret()
	if err != nil {
		return claims, err
	}

	unsignedToken := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := mac.Write([]byte(unsignedToken)); err != nil {
		return claims, err
	}

	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
		return claims, errors.New("invalid token signature")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, err
	}

	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, err
	}

	if time.Now().UTC().Unix() >= claims.Exp {
		return claims, errors.New("token expired")
	}

	return claims, nil
}

func splitToken(token string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	parts = append(parts, token[start:])
	return parts
}
