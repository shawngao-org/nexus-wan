package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config holds validated runtime configuration for the NexusWAN Edge Agent container.
type Config struct {
	ServerStreamURL   string
	NodeToken         string
	StateDir          string
	LogLevel          string
	LogFormat         string
	PreferUserspaceWG bool
	DryRun            bool
}

func LoadFromEnv() (*Config, error) {
	rawURL := strings.TrimSpace(os.Getenv("NEXUS_SERVER_URL"))
	token := strings.TrimSpace(os.Getenv("NEXUS_NODE_TOKEN"))

	if rawURL == "" {
		return nil, errors.New("NEXUS_SERVER_URL environment variable is required")
	}
	if token == "" {
		return nil, errors.New("NEXUS_NODE_TOKEN environment variable is required")
	}
	if len(token) < 16 {
		return nil, errors.New("NEXUS_NODE_TOKEN is invalid (must be at least 16 characters)")
	}

	normalizedURL, err := normalizeStreamURL(rawURL)
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		ServerStreamURL:   normalizedURL,
		NodeToken:         token,
		StateDir:          envOrDefault("AGENT_STATE_DIR", "/var/lib/nexuswan-agent"),
		LogLevel:          envOrDefault("LOG_LEVEL", "info"),
		LogFormat:         envOrDefault("LOG_FORMAT", "json"),
		PreferUserspaceWG: boolOrDefault("WG_PREFER_USERSPACE", false),
		DryRun:            boolOrDefault("AGENT_DRY_RUN", false),
	}
	return cfg, nil
}

// normalizeStreamURL accepts ws://, wss://, http://, or https:// URLs and ensures path ends with /api/v1/agent/stream.
func normalizeStreamURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid NEXUS_SERVER_URL %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("unsupported NEXUS_SERVER_URL scheme %q (expected ws, wss, http, or https)", u.Scheme)
	}

	cleanPath := strings.TrimRight(u.Path, "/")
	if cleanPath == "" {
		u.Path = "/api/v1/agent/stream"
	} else if !strings.HasSuffix(cleanPath, "/agent/stream") {
		u.Path = cleanPath + "/api/v1/agent/stream"
	}
	return u.String(), nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func boolOrDefault(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}
