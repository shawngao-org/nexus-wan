package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Config holds validated runtime settings for the NexusWAN Control-Plane Server.
type Config struct {
	AppEnv             string
	LogLevel           string
	LogFormat          string
	HTTPAddr           string
	DatabaseDSN        string
	MasterKey          string
	JWTSecret          string
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	BootstrapAdminUser string
	BootstrapAdminPass string
	PublicServerURL    string
	CORSOrigins        []string
	TrustedProxies     []string
	AgentDockerImage   string
}

func LoadFromEnv() (*Config, error) {
	cfg := &Config{
		AppEnv:             envOrDefault("APP_ENV", "development"),
		LogLevel:           envOrDefault("LOG_LEVEL", "info"),
		LogFormat:          envOrDefault("LOG_FORMAT", "json"),
		HTTPAddr:           envOrDefault("SERVER_HTTP_ADDR", ":8080"),
		DatabaseDSN:        strings.TrimSpace(os.Getenv("DB_DSN")),
		MasterKey:          strings.TrimSpace(os.Getenv("APP_MASTER_KEY")),
		JWTSecret:          strings.TrimSpace(os.Getenv("JWT_SECRET")),
		AccessTokenTTL:     durationOrDefault("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTokenTTL:    durationOrDefault("REFRESH_TOKEN_TTL", 7*24*time.Hour),
		BootstrapAdminUser: envOrDefault("BOOTSTRAP_ADMIN_USER", "admin"),
		BootstrapAdminPass: envOrDefault("BOOTSTRAP_ADMIN_PASS", "NexusWAN@2026!"),
		PublicServerURL:    strings.TrimRight(envOrDefault("PUBLIC_SERVER_URL", "http://localhost:8090"), "/"),
		CORSOrigins:        splitCSV(envOrDefault("CORS_ORIGINS", "http://localhost:5173,http://localhost:1420,http://localhost:8090")),
		TrustedProxies:     splitCSV(envOrDefault("TRUSTED_PROXIES", "127.0.0.1/32,::1/128,172.16.0.0/12")),
		AgentDockerImage:   envOrDefault("AGENT_DOCKER_IMAGE", "ghcr.io/nexuswan/nexuswan-agent:latest"),
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) IsProduction() bool {
	return strings.EqualFold(c.AppEnv, "production")
}

func (c *Config) Validate() error {
	if c.DatabaseDSN == "" {
		return errors.New("DB_DSN environment variable is required")
	}
	minSecretLen := 16
	if c.IsProduction() {
		minSecretLen = 32
	}
	if len(c.MasterKey) < minSecretLen {
		return fmt.Errorf("APP_MASTER_KEY must be at least %d characters", minSecretLen)
	}
	if len(c.JWTSecret) < minSecretLen {
		return fmt.Errorf("JWT_SECRET must be at least %d characters", minSecretLen)
	}
	if strings.TrimSpace(c.BootstrapAdminUser) == "" || (c.BootstrapAdminPass != "" && len(c.BootstrapAdminPass) < 8) {
		return errors.New("BOOTSTRAP_ADMIN_USER must be non-empty and BOOTSTRAP_ADMIN_PASS at least 8 characters")
	}
	return nil
}

func envOrDefault(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

func durationOrDefault(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	return fallback
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
