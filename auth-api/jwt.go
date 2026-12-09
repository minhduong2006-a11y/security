package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

func jwtSigningKey() ([]byte, error) {
	secret := os.Getenv("JWT_SECRET")

	if len(secret) < 32 {
		return nil, errors.New(
			"JWT_SECRET must be at least 32 characters",
		)
	}

	return []byte(secret), nil
}

// Sinh một JWT ID ngẫu nhiên cho mỗi phiên.
func generateTokenID() (string, error) {
	bytes := make([]byte, 32)

	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	return hex.EncodeToString(bytes), nil
}

func generateJWT(user User) (string, error) {
	key, err := jwtSigningKey()
	if err != nil {
		return "", err
	}

	role, exists := roles[user.RoleID]
	if !exists {
		return "", errors.New("user role not found")
	}

	jti, err := generateTokenID()
	if err != nil {
		return "", err
	}

	now := time.Now()
	expiresAt := now.Add(time.Hour)

	claims := Claims{
		Username: user.Username,
		Role:     role.RoleName,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.UserID,
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	token := jwt.NewWithClaims(
		jwt.SigningMethodHS256,
		claims,
	)

	tokenString, err := token.SignedString(key)
	if err != nil {
		return "", err
	}

	// Chỉ đăng ký Session sau khi ký JWT thành công.
	if err := registerSession(jti, user.UserID, expiresAt); err != nil {
		return "", fmt.Errorf("register session: %w", err)
	}

	return tokenString, nil
}

func validateJWT(tokenString string) (*Claims, error) {
	key, err := jwtSigningKey()
	if err != nil {
		return nil, err
	}

	claims := &Claims{}

	token, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		func(token *jwt.Token) (interface{}, error) {
			if token.Method != jwt.SigningMethodHS256 {
				return nil, errors.New(
					"unexpected signing method",
				)
			}

			return key, nil
		},
	)
	if err != nil {
		return nil, err
	}

	if !token.Valid {
		return nil, errors.New("invalid token")
	}

	if claims.ID == "" || claims.Subject == "" {
		return nil, errors.New("missing session identity")
	}

	// JWT hợp lệ về chữ ký nhưng Session đã bị thu hồi
	// thì vẫn phải từ chối.
	if !isSessionActive(claims.ID, claims.Subject) {
		return nil, errors.New("session is revoked or inactive")
	}

	return claims, nil
}
