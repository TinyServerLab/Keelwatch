package scan

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/keelwatch/keelwatch/internal/model"
)

func isComposeFile(name string) bool {
	n := strings.ToLower(name)
	return (strings.HasPrefix(n, "docker-compose") || strings.HasPrefix(n, "compose")) &&
		(strings.HasSuffix(n, ".yml") || strings.HasSuffix(n, ".yaml"))
}

func isEnvFile(name string) bool {
	n := strings.ToLower(name)
	return n == ".env" || strings.HasSuffix(n, ".env") || strings.HasPrefix(n, ".env.")
}

// ComposeRules scans compose and .env files under the given directories
// (mounted read-only into Keelwatch) for hard-coded and exposed secrets.
func ComposeRules(dirs []string) []model.Finding {
	var out []model.Finding
	for _, root := range dirs {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		baseDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				n := d.Name()
				if n == "node_modules" || n == ".git" || n == "data" || strings.Count(p, string(os.PathSeparator))-baseDepth > 4 {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			compose, env := isComposeFile(name), isEnvFile(name)
			if !compose && !env {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() > 1<<20 {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			fb := &fb{tt: model.TargetFile, target: p}
			same := map[string]int{}
			for _, h := range scanText(string(b)) {
				// Named after the masked value, not the line: moving it keeps an accepted finding
				// accepted, and a new secret never inherits that.
				disc := h.Hit.Key + ":" + h.Hit.Redacted
				if same[disc]++; same[disc] > 1 {
					disc += ":" + strconv.Itoa(same[disc])
				}
				ev := p + ":" + strconv.Itoa(h.Line) + "  " + h.Hit.Key + "=" + h.Hit.Redacted
				switch {
				case compose && (h.Hit.Known || h.Hit.Weak):
					fb.addD("compose-secret", disc, model.CatCredentials, model.SevCritical, "",
						h.Hit.Kind+" hard-coded in compose file",
						"Compose files are often committed to Git and shared. This value is readable by anyone with the file.",
						"Rotate it, then reference it from a `.env` file kept out of Git, or better, a Docker secret (`secrets:` + `<VAR>_FILE`).", ev)
				case compose:
					fb.addD("compose-secret", disc, model.CatCredentials, model.SevHigh, "",
						"Plaintext secret in compose file: "+h.Hit.Key,
						"Secrets written inline in compose files leak through Git, backups and screenshots.",
						"Replace with `${"+h.Hit.Key+"}` and set it in a `.env` file excluded from Git, or use Docker secrets.", ev)
				case env && h.Hit.Weak:
					fb.addD("env-file-weak", disc, model.CatCredentials, model.SevHigh, "",
						"Default/weak credential in "+name+": "+h.Hit.Key,
						"Well-known defaults and very short values are quickly guessed.",
						"Generate a strong value: `openssl rand -base64 32`.", ev)
				}
			}
			if env {
				if info.Mode().Perm()&0o004 != 0 {
					fb.add("env-world-readable", model.CatCredentials, model.SevMedium, "3.x",
						"Secrets file is readable by every user",
						"Any local user or process can read this .env file.",
						"`chmod 600 "+p+"`", info.Mode().Perm().String())
				}
				if inGitRepoUnignored(p) {
					fb.add("env-not-gitignored", model.CatCredentials, model.SevMedium, "",
						".env file is not git-ignored",
						"This file sits in a Git repository whose .gitignore does not exclude it, so it can be committed and pushed.",
						"Add `"+name+"` to .gitignore. If it was ever committed, rotate the secrets and purge them from history.", p)
				}
			}
			out = append(out, fb.out...)
			return nil
		})
	}
	return out
}

// inGitRepoUnignored reports whether p is in a Git repository that would let it be committed.
func inGitRepoUnignored(p string) bool {
	for _, ext := range []string{".example", ".sample", ".template", ".dist"} { // meant to be committed
		if strings.HasSuffix(strings.ToLower(p), ext) {
			return false
		}
	}
	dir := filepath.Dir(p)
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			rel, err := filepath.Rel(dir, p)
			return err == nil && !gitIgnored(dir, filepath.ToSlash(rel))
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return false
}

// gitIgnored applies the .gitignore files from the repository root down to rel.
// shortcut: a user's global Git excludes are outside the mounted folder and are not read.
func gitIgnored(repo, rel string) bool {
	parts := strings.Split(rel, "/")
	for n := 1; n <= len(parts); n++ { // an ignored folder ignores everything below it
		ignored := gitMatch(filepath.Join(repo, ".git", "info", "exclude"), strings.Join(parts[:n], "/"), n < len(parts), false)
		for d := 0; d < n; d++ {
			file := filepath.Join(repo, filepath.Join(parts[:d]...), ".gitignore")
			ignored = gitMatch(file, strings.Join(parts[d:n], "/"), n < len(parts), ignored)
		}
		if ignored {
			return true
		}
	}
	return false
}

// gitMatch returns the verdict of the last matching line of an ignore file, or prev.
func gitMatch(file, rel string, isDir, prev bool) bool {
	b, _ := os.ReadFile(file)
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		l, negated := strings.CutPrefix(l, "!")
		l, dirOnly := strings.CutSuffix(l, "/")
		if dirOnly && !isDir {
			continue
		}
		if re, err := regexp.Compile(gitGlob(l)); err == nil && re.MatchString(rel) {
			prev = !negated
		}
	}
	return prev
}

// gitGlob turns a .gitignore pattern into a regular expression.
func gitGlob(p string) string {
	var re strings.Builder
	re.WriteString("^")
	if !strings.Contains(p, "/") {
		re.WriteString("(?:.*/)?") // no slash: matches at any depth
	}
	p = strings.TrimPrefix(p, "/")
	for i := 0; i < len(p); i++ {
		switch {
		case strings.HasPrefix(p[i:], "**/"):
			re.WriteString("(?:.*/)?")
			i += 2
		case strings.HasPrefix(p[i:], "**"):
			re.WriteString(".*")
			i++
		case p[i] == '*':
			re.WriteString("[^/]*")
		case p[i] == '?':
			re.WriteString("[^/]")
		case p[i] == '[' && strings.Contains(p[i:], "]"):
			end := i + strings.Index(p[i:], "]")
			re.WriteString(strings.Replace(p[i:end+1], "[!", "[^", 1))
			i = end
		case p[i] == '\\' && i+1 < len(p):
			i++
			re.WriteString(regexp.QuoteMeta(p[i : i+1]))
		default:
			if strings.IndexByte(`.+()|^$]{}`, p[i]) >= 0 {
				re.WriteByte('\\')
			}
			re.WriteByte(p[i])
		}
	}
	return re.String() + "$"
}
