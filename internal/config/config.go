package config

import (
	"errors"
	"os"
	"strings"
)

type Config struct {
	DatabaseURL  string
	JWTSecret    []byte
	Port         string
	CookieSecure bool
}

func Load() (Config, error) {
	cfg := Config{
		DatabaseURL:  strings.TrimSpace(os.Getenv("DATABASE_URL")),
		JWTSecret:    []byte(os.Getenv("JWT_SECRET")),
		Port:         strings.TrimSpace(os.Getenv("PORT")),
		CookieSecure: strings.EqualFold(os.Getenv("COOKIE_SECURE"), "true"),
	}
	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	if len(cfg.JWTSecret) < 32 {
		return Config{}, errors.New("JWT_SECRET must contain at least 32 bytes")
	}
	if cfg.Port == "" {
		cfg.Port = "8080"
	}
	return cfg, nil
}
