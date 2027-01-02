package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
)

type WebhookEvent struct {
	Event     string         `json:"event"`
	Timestamp time.Time      `json:"timestamp"`
	Payload   map[string]any `json:"payload"`
}

// WebhookDispatcher delivers HMAC-SHA256 signed domain events to external plugins/bots asynchronously.
type WebhookDispatcher struct {
	sysRepo    *repo.SystemRepo
	vault      *crypto.Vault
	log        *slog.Logger
	httpClient *http.Client
	queue      chan WebhookEvent
}

func NewWebhookDispatcher(sysRepo *repo.SystemRepo, vault *crypto.Vault, log *slog.Logger) *WebhookDispatcher {
	blockPrivate := strings.EqualFold(strings.TrimSpace(os.Getenv("WEBHOOK_BLOCK_PRIVATE_IPS")), "true")
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid webhook host:port: %w", err)
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("webhook target DNS lookup failed")
			}
			var targetIP netip.Addr
			for _, candidate := range ips {
				ip := candidate.Unmap()
				if isBlockedWebhookTargetIP(ip, blockPrivate) {
					return nil, errors.New("webhook target IP is restricted by SSRF protection")
				}
				if !targetIP.IsValid() {
					targetIP = ip
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(targetIP.String(), port))
		},
	}

	return &WebhookDispatcher{
		sysRepo: sysRepo,
		vault:   vault,
		log:     log.With(slog.String("module", "webhook")),
		httpClient: &http.Client{
			Timeout:   8 * time.Second,
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		queue: make(chan WebhookEvent, 256),
	}
}

func isBlockedWebhookTargetIP(ip netip.Addr, blockPrivate bool) bool {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip.Is4() {
		// Always block loopback, unspecified, link-local / cloud metadata IMDS (169.254.169.254 & Alibaba Cloud 100.100.100.200), and broadcast
		if netip.MustParsePrefix("169.254.0.0/16").Contains(ip) ||
			netip.MustParsePrefix("127.0.0.0/8").Contains(ip) ||
			netip.MustParsePrefix("0.0.0.0/8").Contains(ip) ||
			ip == netip.MustParseAddr("100.100.100.200") ||
			ip == netip.MustParseAddr("255.255.255.255") {
			return true
		}
		if blockPrivate && (ip.IsPrivate() ||
			netip.MustParsePrefix("100.64.0.0/10").Contains(ip) ||
			netip.MustParsePrefix("198.18.0.0/15").Contains(ip)) {
			return true
		}
	} else if ip.Is6() && blockPrivate && ip.IsPrivate() {
		return true
	}
	return false
}

func (d *WebhookDispatcher) Start(ctx context.Context) {
	const workers = 2
	for i := 0; i < workers; i++ {
		go d.worker(ctx)
	}
}

// Emit enqueues a domain event without blocking caller transactions.
func (d *WebhookDispatcher) Emit(eventName string, payload map[string]any) {
	evt := WebhookEvent{
		Event:     eventName,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}
	select {
	case d.queue <- evt:
	default:
		d.log.Warn("webhook queue full, dropping event", slog.String("event", eventName))
	}
}

// SendTest synchronously delivers a signed ping event to a single webhook endpoint for connectivity testing.
func (d *WebhookDispatcher) SendTest(ctx context.Context, webhookID string) (int, error) {
	wh, err := d.sysRepo.FindWebhookByID(ctx, webhookID)
	if err != nil {
		return 0, apperr.Internal("查询 Webhook 失败", err)
	}
	if wh == nil {
		return 0, apperr.NotFound("Webhook")
	}

	evt := WebhookEvent{
		Event:     "webhook.test",
		Timestamp: time.Now().UTC(),
		Payload: map[string]any{
			"webhook_id": wh.ID,
			"name":       wh.Name,
			"message":    "NexusWAN signed webhook connectivity test",
		},
	}
	statusCode, deliverErr := d.deliverOne(ctx, wh, evt)
	errStr := ""
	if deliverErr != nil {
		errStr = deliverErr.Error()
	}
	_ = d.sysRepo.UpdateWebhookDeliveryStatus(ctx, wh.ID, statusCode, errStr)
	if deliverErr != nil {
		return statusCode, apperr.BadRequest(fmt.Sprintf("测试推送失败: %v", deliverErr))
	}
	return statusCode, nil
}

func (d *WebhookDispatcher) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case evt := <-d.queue:
			d.dispatchEvent(ctx, evt)
		}
	}
}

func (d *WebhookDispatcher) dispatchEvent(ctx context.Context, evt WebhookEvent) {
	hooks, err := d.sysRepo.ListWebhooks(ctx, true)
	if err != nil || len(hooks) == 0 {
		return
	}
	for i := range hooks {
		wh := &hooks[i]
		if !subscribesTo(wh.Events.Data, evt.Event) {
			continue
		}
		statusCode, deliverErr := d.deliverOne(ctx, wh, evt)
		errMsg := ""
		if deliverErr != nil {
			errMsg = deliverErr.Error()
			d.log.Warn("webhook delivery failed",
				slog.String("webhook_id", wh.ID),
				slog.String("event", evt.Event),
				slog.String("error", errMsg),
			)
		}
		_ = d.sysRepo.UpdateWebhookDeliveryStatus(ctx, wh.ID, statusCode, errMsg)
	}
}

func (d *WebhookDispatcher) deliverOne(ctx context.Context, wh *model.WebhookEndpoint, evt WebhookEvent) (int, error) {
	secret, err := d.vault.DecryptWithAAD(wh.SecretEnc, "webhook:"+wh.ID)
	if err != nil {
		return 0, fmt.Errorf("decrypt webhook secret: %w", err)
	}

	bodyBytes, err := json.Marshal(evt)
	if err != nil {
		return 0, err
	}

	ts := strconv.FormatInt(evt.Timestamp.Unix(), 10)
	signingInput := ts + "." + string(bodyBytes)
	sig := crypto.SignHMACSHA256(secret, signingInput)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wh.URL, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "NexusWAN-Webhook/1.0")
	req.Header.Set("X-NexusWAN-Event", evt.Event)
	req.Header.Set("X-NexusWAN-Timestamp", ts)
	req.Header.Set("X-NexusWAN-Signature", "sha256="+sig)

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return 0, errors.New("webhook HTTP delivery failed (target unreachable or blocked)")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("remote endpoint returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func subscribesTo(subscribed []string, target string) bool {
	for _, ev := range subscribed {
		if ev == "*" || ev == target {
			return true
		}
	}
	return false
}
