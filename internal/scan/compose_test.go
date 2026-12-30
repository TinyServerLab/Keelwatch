package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The answer must match Git's own.
func TestEnvFileIgnoredLikeGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	for _, c := range []struct{ ignore, nested, file string }{
		{".env\n", "", "prod.env"},
		{".env\n", "", ".env.production"},
		{".env\n", "", ".env"},
		{".env\n", "", "app/.env"},
		{"**/.env\n", "", ".env"},
		{"**/.env\n", "", "app/web/.env"},
		{"/.env\n", "", "app/.env"},
		{"*.env\n", "", "app/prod.env"},
		{".env*\n!.env.production\n", "", ".env.production"},
		{"app/\n!app/.env\n", "", "app/.env"}, // Git cannot re-include below an ignored folder
		{"app/.env\n", "", "web/app/.env"},
		{"app/**\n", "", "app/web/.env"},
		{"# .env\n", "", ".env"},
		{".env/\n", "", ".env"},
		{".en[uv]\r\n", "", ".env"},
		{"", ".env\n", "app/.env"},
		{".env\n", "!.env\n", "app/.env"},
		{"", "", ".env"},
	} {
		dir := t.TempDir()
		run := func(args ...string) error {
			cmd := exec.Command(git, append([]string{"-C", dir, "-c", "core.excludesFile=/dev/null"}, args...)...)
			return cmd.Run()
		}
		if err := run("init", "-q"); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, c.file)
		_ = os.MkdirAll(filepath.Join(dir, "app"), 0o755)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(c.ignore), 0o644)
		if c.nested != "" {
			_ = os.WriteFile(filepath.Join(dir, "app", ".gitignore"), []byte(c.nested), 0o644)
		}
		_ = os.WriteFile(p, []byte("A=1"), 0o600)
		want := run("check-ignore", "-q", c.file) != nil
		if got := inGitRepoUnignored(p); got != want {
			t.Errorf(".gitignore %q, app/.gitignore %q, file %s: unignored=%v, Git says %v", c.ignore, c.nested, c.file, got, want)
		}
	}
	// Templates are meant to be committed.
	dir := t.TempDir()
	_ = os.Mkdir(filepath.Join(dir, ".git"), 0o755)
	p := filepath.Join(dir, ".env.example")
	_ = os.WriteFile(p, []byte("A=1"), 0o600)
	if inGitRepoUnignored(p) {
		t.Error(".env.example reported as not ignored")
	}
}
