package main

import (
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	defaultJWTValidity = 60 * time.Minute
)

type tokenClaims struct {
	UserID  int  `json:"user_id"`
	IsAdmin bool `json:"is_admin"`
	jwt.RegisteredClaims
}

func generateJWT(userID int, isAdmin bool) (string, error) {
	now := time.Now().UTC()
	claims := tokenClaims{
		UserID:  userID,
		IsAdmin: isAdmin,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   strconv.Itoa(userID),
			ExpiresAt: jwt.NewNumericDate(now.Add(defaultJWTValidity)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}

	secret, err := getJWTSecret()
	if err != nil {
		return "", err
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(secret))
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

	secret, err := getJWTSecret()
	if err != nil {
		return claims, err
	}

	parsedToken, err := jwt.ParseWithClaims(
		token,
		&claims,
		func(token *jwt.Token) (any, error) {
			return []byte(secret), nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		switch {
		case errors.Is(err, jwt.ErrTokenSignatureInvalid):
			return claims, errors.New("invalid token signature")
		case errors.Is(err, jwt.ErrTokenExpired):
			return claims, errors.New("token expired")
		default:
			return claims, err
		}
	}

	if !parsedToken.Valid {
		return claims, errors.New("invalid token")
	}

	return claims, nil
}
