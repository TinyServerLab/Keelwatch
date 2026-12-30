package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

type secretPattern struct {
	Name string
	Re   *regexp.Regexp
}

// Value patterns for well-known credential formats. A match means a real
// credential is almost certainly present.
var secretPatterns = []secretPattern{
	{"AWS access key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"GitHub token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b`)},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`)},
	{"Slack token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`)},
	{"Stripe live key", regexp.MustCompile(`\b[rs]k_live_[0-9A-Za-z]{20,}\b`)},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"Anthropic API key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}\b`)},
	{"OpenAI API key", regexp.MustCompile(`\bsk-(proj-)?[A-Za-z0-9_\-]{32,}\b`)},
	{"Telegram bot token", regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b`)},
	{"Discord webhook", regexp.MustCompile(`https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{30,}`)},
	{"Private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY`)},
	{"JSON Web Token", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`)},
	{"Database URL with password", regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^:\s/@]+:[^@\s]{3,}@`)},
	{"URL with password", regexp.MustCompile(`\bhttps?://[^:\s/@?#]+:[^$@\s/?#][^@\s/?#]{2,}@`)},
}

var secretNameRe = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth[_-]?key|client[_-]?secret|encryption[_-]?key|jwt|(^|[_-])key$)`)

// Names that look secret-ish but are configuration knobs, not credentials.
var secretNameAllow = regexp.MustCompile(`(?i)(_FILE$|_PATH$|_URL$|_HOST$|_PORT$|_USER(NAME)?$|_ENABLED?$|_LENGTH$|_TTL$|_EXPIR|_TIMEOUT$|_ALGORITHM$|_ISSUER$|_TYPE$|_MODE$|^PASSWORD_HASH|PUBLIC|_ID$)`)

var weakValues = map[string]bool{
	"password": true, "changeme": true, "change_me": true, "admin": true, "secret": true,
	"123456": true, "12345678": true, "root": true, "toor": true, "pass": true, "test": true,
	"default": true, "letmein": true, "qwerty": true, "postgres": true, "example": true,
}

// Redact shows enough to recognise a value without disclosing it.
func Redact(v string) string {
	if len(v) < 8 { // the hash of a short value is easy to reverse
		return fmt.Sprintf("… (%d chars)", len(v))
	}
	h := sha256.Sum256([]byte(v))
	shown := ""
	if len(v) >= 12 {
		shown = v[:4]
	}
	return fmt.Sprintf("%s… (%d chars, sha256:%s)", shown, len(v), hex.EncodeToString(h[:4]))
}

// Places a command line carries a secret. Groups 1 and 2 are kept, the value between them is replaced.
// shortcut: events lose the original quoting and programs name flags freely, so this is best effort;
// add a pattern when a new client turns up.
var cmdSecretRes = func() []*regexp.Regexp {
	const (
		name  = `[\w.-]*(?:pass|pwd|secret|token|credential|jwt|(?:api|access|auth|private|encryption|[_-])[_-]?key)[\w.-]*`
		value = `(?:"[^"]*"|'[^']*'|\S+)`
	)
	var out []*regexp.Regexp
	for _, p := range []string{
		`(?i)(-----BEGIN [A-Z ]*PRIVATE KEY).*`,
		`(://[^:\s/@]*:)\S+(@)`,                                                    // scheme://user:value@host
		`(?i)(` + name + `["']?\s*[=:]\s*)` + value,                                // PGPASSWORD=value, --token=value, "password":"value"
		`(?i)(\s-` + name + `\s+)(?:"[^"]*"|'[^']*'|[^\s-]\S*|-[^\s-]\S*)`,         // --password value, but not --password --next-flag
		`(?i)(\b(?:bearer|basic|password|requirepass|identified\s+by)\s+)` + value, // Authorization header, SQL, redis
		`(\b(?:mysql|mariadb)\S*\s(?:.*?\s)?-p)` + value,                           // -pvalue; a space means "prompt"
		`(\b(?:mongo\w*|sshpass)\s(?:.*?\s)?-p\s*)` + value,                        // -p value
		`(\bredis-cli\s(?:.*?\s)?-a\s*)` + value,                                   // -a value
		`(\b(?:curl|wget)\s(?:.*?\s)?(?:-u\s*|--user[\s=]+)["']?[^\s:]+:)` + value, // -u user:value
	} {
		out = append(out, regexp.MustCompile(`(?s)`+p))
	}
	return out
}()

// redactCmd removes credentials from a command line before it is stored, shown or sent.
func redactCmd(cmd string) string {
	for _, p := range secretPatterns {
		if p.Name != "Private key" && !strings.HasSuffix(p.Name, "URL with password") { // handled below, keeping the context
			cmd = p.Re.ReplaceAllString(cmd, "[redacted]")
		}
	}
	for _, re := range cmdSecretRes {
		cmd = re.ReplaceAllString(cmd, "${1}[redacted]${2}")
	}
	return cmd
}

// passwordName matches names that hold a password and nothing else, so even a very short value counts.
var passwordName = regexp.MustCompile(`(?i)((password|passwd|pwd)|(^|[_-])pass)$`)

// notPassword matches short settings: a YAML null or empty value, y/n, a duration.
var notPassword = regexp.MustCompile(`(?i)^(~|\{\}|\[\]|y|n|\d+[smhdw])$`)

type secretHit struct {
	Key      string
	Kind     string // pattern name, "plaintext secret" or "weak default"
	Known    bool   // matched a well-known credential format
	Weak     bool   // a well-known default or very short
	Redacted string
}

// classifyKV inspects one KEY=VALUE pair.
func classifyKV(key, val string) *secretHit {
	val = strings.TrimSpace(strings.Trim(val, `"'`))
	if val == "" {
		return nil
	}
	real := varPassword.ReplaceAllString(val, "://@")
	for _, p := range secretPatterns {
		if p.Re.MatchString(real) {
			return &secretHit{Key: key, Kind: p.Name, Known: true, Redacted: Redact(val)}
		}
	}
	if !secretNameRe.MatchString(key) || secretNameAllow.MatchString(key) {
		return nil
	}
	if strings.HasPrefix(val, "/run/secrets/") || strings.HasPrefix(val, "${") || strings.HasPrefix(val, "$(") {
		return nil
	}
	if b := strings.ToLower(val); b == "true" || b == "false" || b == "none" || b == "null" ||
		b == "yes" || b == "no" || b == "on" || b == "off" || b == "0" || b == "1" {
		return nil
	}
	if weakValues[strings.ToLower(val)] {
		return &secretHit{Key: key, Kind: "weak default credential", Weak: true, Redacted: Redact(val)}
	}
	if len(val) < 6 {
		if passwordName.MatchString(key) && !notPassword.MatchString(val) {
			return &secretHit{Key: key, Kind: "very short password", Weak: true, Redacted: Redact(val)}
		}
		return nil
	}
	return &secretHit{Key: key, Kind: "plaintext secret", Redacted: Redact(val)}
}

// scanEnv checks container/image environment variables.
func scanEnv(env []string) []secretHit {
	var out []secretHit
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if h := classifyKV(k, v); h != nil {
			out = append(out, *h)
		}
	}
	return out
}

var kvLineRe = regexp.MustCompile(`^\s*-?\s*["']?([A-Za-z_][A-Za-z0-9_.\-]*)["']?\s*[:=]\s*(.+?)\s*$`)

// varRef is a whole value taken from a variable: compose fills in $VAR like ${VAR}.
var varRef = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)

// varPassword is a URL login whose password comes from a variable, without a hard-coded default.
var varPassword = regexp.MustCompile(`://[^:\s/@]*:\$(\w+|\{\w+(:?\?[^}]*)?\})@`)

// varDefault is ${VAR:-default}; the default is hard-coded in the file.
var varDefault = regexp.MustCompile(`^\$\{\w+:?-(.*)\}$`)

var filePath = regexp.MustCompile(`^/[\w./-]+\.[a-z]{2,5}$`)

// scanText checks a compose/.env file line by line.
func scanText(content string) []struct {
	Line int
	Hit  secretHit
} {
	var out []struct {
		Line int
		Hit  secretHit
	}
	for i, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		var hit *secretHit
		if m := kvLineRe.FindStringSubmatch(t); m != nil {
			val := strings.Trim(m[2], `"'`)
			if d := varDefault.FindStringSubmatch(val); d != nil {
				val = d[1]
				if filePath.MatchString(val) {
					continue
				}
			}
			switch {
			case m[1] == "secrets" && strings.HasPrefix(val, "["): // names of Docker secrets, the recommended setup
			case varRef.MatchString(val):
			default:
				hit = classifyKV(m[1], val)
			}
		} else {
			t = varPassword.ReplaceAllString(t, "://@")
			for _, p := range secretPatterns {
				if p.Re.MatchString(t) {
					hit = &secretHit{Key: "(inline)", Kind: p.Name, Known: true, Redacted: Redact(p.Re.FindString(t))}
					break
				}
			}
		}
		if hit != nil {
			out = append(out, struct {
				Line int
				Hit  secretHit
			}{i + 1, *hit})
		}
	}
	return out
}
