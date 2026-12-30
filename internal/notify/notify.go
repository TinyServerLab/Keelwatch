// Package notify sends alerts to ntfy, Discord, Telegram, Slack-compatible
// or generic JSON webhooks. Configured from environment variables, with
// per-field overrides saved from the Settings page.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

type Message struct {
	Title    string `json:"title"`
	Body     string `json:"body"`
	Severity string `json:"severity"`
	URL      string `json:"url,omitempty"`
}

type Config struct {
	NtfyURL        string `json:"ntfyURL,omitempty"` // full topic URL, e.g. https://ntfy.sh/my-topic
	NtfyToken      string `json:"ntfyToken,omitempty"`
	DiscordWebhook string `json:"discordWebhook,omitempty"`
	SlackWebhook   string `json:"slackWebhook,omitempty"`
	TelegramToken  string `json:"telegramToken,omitempty"`
	TelegramChat   string `json:"telegramChat,omitempty"`
	WebhookURL     string `json:"webhookURL,omitempty"` // generic JSON POST of Message
}

// Field describes one setting, for the Settings form and its validation.
type Field struct {
	Key, Channel, Label string
	URL                 bool
	ptr                 func(*Config) *string
}

func (f Field) Get(c *Config) *string { return f.ptr(c) }

var chatID = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$`)

// Check validates a value typed into the Settings form ("" clears it).
func (f Field) Check(v string) error {
	switch {
	case v == "":
		return nil
	case len(v) > 2048 || strings.ContainsAny(v, "\r\n\t "):
		return errors.New("too long or contains whitespace")
	case f.URL:
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("must be an http(s):// URL")
		}
	case f.Key == "telegramChat" && !chatID.MatchString(v):
		return errors.New("must be a numeric chat ID or @channel")
	}
	return nil
}

var Fields = []Field{
	{"ntfyURL", "ntfy", "Topic URL", true, func(c *Config) *string { return &c.NtfyURL }},
	{"ntfyToken", "ntfy", "Access token (optional)", false, func(c *Config) *string { return &c.NtfyToken }},
	{"discordWebhook", "discord", "Webhook URL", true, func(c *Config) *string { return &c.DiscordWebhook }},
	{"slackWebhook", "slack", "Webhook URL", true, func(c *Config) *string { return &c.SlackWebhook }},
	{"telegramToken", "telegram", "Bot token", false, func(c *Config) *string { return &c.TelegramToken }},
	{"telegramChat", "telegram", "Chat ID", false, func(c *Config) *string { return &c.TelegramChat }},
	{"webhookURL", "webhook", "Webhook URL (JSON POST)", true, func(c *Config) *string { return &c.WebhookURL }},
}

type Notifier struct {
	mu     sync.RWMutex
	env    Config // from environment / .env
	ui     Config // saved in Settings; a non-empty field wins over env
	client *http.Client
}

func New(cfg Config) *Notifier {
	return &Notifier{env: cfg, client: &http.Client{Timeout: 15 * time.Second}}
}

// SetOverride replaces the Settings-page values. Empty fields fall back to env.
func (n *Notifier) SetOverride(c Config) {
	n.mu.Lock()
	n.ui = c
	n.mu.Unlock()
}

func (n *Notifier) cfg() Config {
	n.mu.RLock()
	defer n.mu.RUnlock()
	c := n.env
	for _, f := range Fields {
		if v := *f.ptr(&n.ui); v != "" {
			*f.ptr(&c) = v
		}
	}
	return c
}

// Sources reports where each field's value comes from: "ui", "env" or "" (unset). Never the value.
func (n *Notifier) Sources() map[string]string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := map[string]string{}
	for _, f := range Fields {
		switch {
		case *f.ptr(&n.ui) != "":
			out[f.Key] = "ui"
		case *f.ptr(&n.env) != "":
			out[f.Key] = "env"
		default:
			out[f.Key] = ""
		}
	}
	return out
}

// Channels lists configured channel names (never their secrets).
func (n *Notifier) Channels() []string {
	cfg := n.cfg()
	var c []string
	if cfg.NtfyURL != "" {
		c = append(c, "ntfy")
	}
	if cfg.DiscordWebhook != "" {
		c = append(c, "discord")
	}
	if cfg.SlackWebhook != "" {
		c = append(c, "slack")
	}
	if cfg.TelegramToken != "" && cfg.TelegramChat != "" {
		c = append(c, "telegram")
	}
	if cfg.WebhookURL != "" {
		c = append(c, "webhook")
	}
	return c
}

func (n *Notifier) Enabled() bool { return len(n.Channels()) > 0 }

// ErrPartial is part of Send's error when at least one channel did accept the message.
var ErrPartial = errors.New("other channels were notified")

// Send posts m to every configured channel and joins their errors.
func (n *Notifier) Send(ctx context.Context, m Message) error {
	cfg := n.cfg()
	var errs []error
	body := m.Body
	if m.URL != "" {
		body += "\n" + m.URL
	}
	if u := cfg.NtfyURL; u != "" {
		prio := map[string]string{"critical": "urgent", "high": "high", "medium": "default"}[m.Severity]
		if prio == "" {
			prio = "low"
		}
		h := map[string]string{"Title": m.Title, "Priority": prio, "Tags": "shield"}
		if cfg.NtfyToken != "" {
			h["Authorization"] = "Bearer " + cfg.NtfyToken
		}
		if m.URL != "" {
			h["Click"] = m.URL
		}
		errs = append(errs, n.post(ctx, u, "text/plain", []byte(m.Body), h))
	}
	if u := cfg.DiscordWebhook; u != "" {
		b, _ := json.Marshal(map[string]any{"username": "Keelwatch", "content": trim("**"+m.Title+"**\n"+body, 1900)})
		errs = append(errs, n.post(ctx, u, "application/json", b, nil))
	}
	if u := cfg.SlackWebhook; u != "" {
		b, _ := json.Marshal(map[string]any{"text": trim("*"+m.Title+"*\n"+body, 3000)})
		errs = append(errs, n.post(ctx, u, "application/json", b, nil))
	}
	if cfg.TelegramToken != "" && cfg.TelegramChat != "" {
		u := "https://api.telegram.org/bot" + cfg.TelegramToken + "/sendMessage"
		b, _ := json.Marshal(map[string]any{"chat_id": cfg.TelegramChat, "text": trim(m.Title+"\n\n"+body, 4000), "disable_web_page_preview": true})
		err := n.post(ctx, u, "application/json", b, nil)
		if err != nil {
			err = errors.New("telegram: request failed") // never echo the bot token
		}
		errs = append(errs, err)
	}
	if u := cfg.WebhookURL; u != "" {
		b, _ := json.Marshal(m)
		errs = append(errs, n.post(ctx, u, "application/json", b, nil))
	}
	err := errors.Join(errs...)
	if err != nil && slices.Contains(errs, nil) {
		err = errors.Join(err, ErrPartial)
	}
	return err
}

func (n *Notifier) post(ctx context.Context, u, ct string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return errors.New("a notification URL is not valid") // err quotes the URL, which holds the secret
	}
	req.Header.Set("Content-Type", ct)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // ue itself prints the full URL, which holds the secret
		}
		return fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: %s", req.URL.Host, resp.Status)
	}
	return nil
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
