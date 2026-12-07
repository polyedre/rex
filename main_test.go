package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// End-to-end: a local bash stands in for an ssh session.
func TestRex(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "rex")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	sockName := fmt.Sprintf("rextest-%d", os.Getpid())
	t.Setenv("REX_SOCKET", sockName)
	t.Cleanup(func() { exec.Command("tmux", "-L", sockName, "kill-server").Run() })

	rex := func(args ...string) (string, int) {
		out, err := exec.Command(bin, args...).Output()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}

	if _, code := rex("add", "box", "env", "HISTFILE=/dev/null", "PS1=$ ", "bash", "--norc", "--noprofile"); code != 0 {
		t.Fatal("add failed")
	}
	if _, code := rex("add", "box", "bash"); code == 0 {
		t.Fatal("duplicate add should fail")
	}
	if _, code := rex("add", "oops", "cd", "/tmp"); code == 0 {
		t.Fatal("add of a command that exits at once should fail")
	}

	// No command: a local $SHELL, started in rex's own working directory.
	dir := t.TempDir()
	t.Setenv("SHELL", "/bin/sh")
	cmd := exec.Command(bin, "add", "here")
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		t.Fatalf("add without command: %v", err)
	}
	if out, _ := rex("here", "pwd -P"); out != mustEval(t, dir)+"\n" {
		t.Errorf("pane cwd = %q, want %q", out, dir)
	}

	cases := []struct {
		args []string
		out  string
		code int
	}{
		{[]string{"box", "echo", "hi"}, "hi\n", 0},
		{[]string{"box", "printf x"}, "x", 0},
		{[]string{"box", "true"}, "", 0},
		{[]string{"box", "false"}, "", 1},
		{[]string{"box", "sh -c 'exit 3'"}, "", 3},
		{[]string{"box", "cd /tmp"}, "", 0},
		{[]string{"box", "pwd"}, "/tmp\n", 0}, // shell state persists
		{[]string{"box", "printf '%s|%s|%s\\n' \"a!b\" '$HOME' \"t\tx\""}, "a!b|$HOME|t\tx\n", 0},
		{[]string{"box", "echo a\necho b"}, "a\nb\n", 0},
		{[]string{"box", "cat"}, "", 0}, // stdin is /dev/null, doesn't hang
		{[]string{"-t", "1", "box", "sleep 30"}, "", 124},
		{[]string{"box", "echo after"}, "after\n", 0}, // timeout's C-c left pane usable
		{[]string{"nope", "true"}, "", 255},
	}
	for _, c := range cases {
		out, code := rex(c.args...)
		if code != c.code || (c.code != 124 && out != c.out) {
			t.Errorf("rex %q = %q, %d; want %q, %d", c.args, out, code, c.out, c.code)
		}
	}

	if out, code := rex("version"); code != 0 || out == "" {
		t.Errorf("version = %q, %d", out, code)
	}
	if out, _ := rex("ls"); out == "" {
		t.Error("ls empty")
	}
	rex("rm", "box")
	if _, code := rex("box", "true"); code != 255 {
		t.Error("rm didn't remove target")
	}
}

func mustEval(t *testing.T, p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
