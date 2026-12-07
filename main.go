// rex runs commands in shells living in tmux panes. A human registers a
// target (e.g. `rex add prod ssh prod.example.com`), logs in once in the pane,
// and agents then run `rex prod 'uptime'` without ever touching credentials.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const session = "rex"

const usage = `usage:
  rex add <target> [command...]     start a pane in the current dir running <command>
                                    (e.g. ssh host; default: a local $SHELL)
  rex attach [target]               attach to the panes (log in, watch agents)
  rex ls                            list targets
  rex rm <target>                   kill a target's pane
  rex [-t secs] <target> <cmd...>   run cmd in target, print output, exit with its code
                                    (default timeout 300s; on timeout sends C-c, exits 124)
  rex version                       print the version
`

// version is set at release time with -ldflags "-X main.version=v1.2.3".
var version = ""

var (
	sock   = envOr("REX_SOCKET", "rex") // dedicated tmux server: `tmux -L rex`
	nameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

func main() {
	a := os.Args[1:]
	timeout := 300 * time.Second
	if len(a) >= 2 && a[0] == "-t" {
		s, err := strconv.ParseFloat(a[1], 64)
		if err != nil || s <= 0 {
			fail(2, "bad timeout %q", a[1])
		}
		timeout, a = time.Duration(s*float64(time.Second)), a[2:]
	}
	if len(a) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch a[0] {
	case "-h", "--help", "help":
		fmt.Print(usage)
	case "-v", "--version", "version":
		fmt.Println(buildVersion())
	case "add":
		if len(a) < 2 {
			fail(2, "usage: rex add <target> [command...]")
		}
		add(a[1], a[2:])
	case "attach":
		attach(a[1:])
	case "ls":
		out, _ := tmux("list-windows", "-t", "="+session, "-F", "#{window_name}\t#{pane_start_command}")
		fmt.Print(out)
	case "rm":
		if len(a) != 2 {
			fail(2, "usage: rex rm <target>")
		}
		if _, err := tmux("kill-window", "-t", target(a[1])); err != nil {
			fail(1, "%v", err)
		}
	default:
		if len(a) < 2 {
			fail(2, "usage: rex <target> <command...>")
		}
		os.Exit(run(a[0], strings.Join(a[1:], " "), timeout))
	}
}

func add(name string, cmd []string) {
	switch name {
	case "add", "attach", "ls", "rm", "help", "version":
		fail(2, "%q is a reserved name", name)
	}
	if !nameRe.MatchString(name) {
		fail(2, "target name must match %s", nameRe)
	}
	if len(cmd) == 0 {
		cmd = []string{envOr("SHELL", "sh")}
	}
	cwd, err := os.Getwd()
	if err != nil {
		fail(1, "%v", err)
	}
	if _, e := tmux("has-session", "-t", "="+session); e != nil {
		// history-limit only applies to panes created after it is set, so set it before the first one.
		_, err = tmux(append([]string{"start-server", ";", "set", "-g", "history-limit", "50000", ";",
			"new-session", "-d", "-s", session, "-n", name, "-c", cwd}, cmd...)...)
	} else if _, e := tmux("list-panes", "-t", target(name)); e == nil {
		fail(1, "target %q already exists", name)
	} else {
		_, err = tmux(append([]string{"new-window", "-d", "-t", session + ":", "-n", name, "-c", cwd}, cmd...)...)
	}
	if err != nil {
		fail(1, "%v", err)
	}
	// A command that isn't a long-lived program (typo, `cd dir`, failed ssh) takes its pane with it.
	time.Sleep(300 * time.Millisecond)
	if _, e := tmux("list-panes", "-t", target(name)); e != nil {
		fail(1, "%q exited right away; a target needs a long-lived shell (e.g. ssh host, bash)", strings.Join(cmd, " "))
	}
	fmt.Printf("started %s; log in with: rex attach %s\n", name, name)
}

func attach(a []string) {
	path, err := exec.LookPath("tmux")
	if err != nil {
		fail(1, "%v", err)
	}
	args := []string{"tmux", "-L", sock}
	if len(a) > 0 {
		args = append(args, "select-window", "-t", target(a[0]), ";")
	}
	args = append(args, "attach", "-t", "="+session)
	os.Unsetenv("TMUX") // separate server, so attaching from inside tmux is fine
	fail(1, "%v", syscall.Exec(path, args, os.Environ()))
}

func run(name, cmd string, timeout time.Duration) int {
	pane, err := tmux("list-panes", "-t", target(name), "-F", "#{pane_id}")
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex: no target %q (see rex ls)\n", name)
		return 255
	}
	pane = strings.Fields(pane)[0]

	// One command per pane at a time; concurrent callers queue.
	lock, err := os.OpenFile(filepath.Join(os.TempDir(), fmt.Sprintf("rex-%d-%s-%s.lock", os.Getuid(), sock, name)), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		fail(255, "%v", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		fail(255, "%v", err)
	}

	b := make([]byte, 8)
	rand.Read(b)
	id := hex.EncodeToString(b)
	// The command travels base64'd so tabs, `!`, quotes and newlines reach the shell verbatim
	// instead of being interpreted by readline. Markers are split across printf args so the
	// echoed input line never contains them; only the command's real output does.
	// eval (not a subshell) keeps cwd/env between calls; stdin is /dev/null so nothing waits on it.
	line := fmt.Sprintf(" printf '%%s%%s\\n' __REX_S %s; export PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER=cat;"+
		" eval \"$(printf %%s %s | base64 -d)\" </dev/null; printf '\\n%%s%%s:%%d\\n' __REX_E %s $?",
		id, base64.StdEncoding.EncodeToString([]byte(cmd)), id)
	if _, err := tmux("send-keys", "-t", pane, "-l", line); err != nil {
		fail(255, "%v", err)
	}
	tmux("send-keys", "-t", pane, "Enter")

	// No ^ anchors: when the echoed input ends exactly at the pane edge, -J glues the marker onto it.
	done := regexp.MustCompile(`(?s)__REX_S` + id + `\n(.*?)\n?__REX_E` + id + `:(\d+)`)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	deadline := time.After(timeout)
	for {
		// ponytail: rescans the whole scrollback every tick; track history_size if this gets slow.
		out, err := tmux("capture-pane", "-p", "-J", "-S", "-", "-t", pane)
		if err != nil {
			fmt.Fprintf(os.Stderr, "rex: target %q gone (connection closed?)\n", name)
			return 255
		}
		out = trimLines(out)
		if m := done.FindStringSubmatch(out); m != nil {
			fmt.Print(m[1])
			code, _ := strconv.Atoi(m[2])
			return code
		}
		abort := func(code int, msg string) int {
			tmux("send-keys", "-t", pane, "C-c")
			if i := strings.LastIndex(out, "__REX_S"+id+"\n"); i >= 0 {
				fmt.Print(out[i+len(id)+8:]) // partial output
			}
			fmt.Fprintf(os.Stderr, "\nrex: %s, sent C-c\n", msg)
			return code
		}
		select {
		case <-deadline:
			return abort(124, fmt.Sprintf("timed out after %s", timeout))
		case <-sig:
			return abort(130, "interrupted")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// capture-pane -J keeps trailing spaces of each line; drop them.
// ponytail: also eats real trailing whitespace in output.
func trimLines(s string) string {
	l := strings.Split(s, "\n")
	for i := range l {
		l[i] = strings.TrimRight(l[i], " ")
	}
	return strings.Join(l, "\n")
}

// buildVersion prefers the release ldflag, then the module version `go install` records.
func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

func target(name string) string { return "=" + session + ":=" + name }

func tmux(args ...string) (string, error) {
	out, err := exec.Command("tmux", append([]string{"-L", sock}, args...)...).Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		err = fmt.Errorf("tmux %s: %s", args[0], strings.TrimSpace(string(ee.Stderr)))
	}
	return string(out), err
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fail(code int, f string, a ...any) {
	fmt.Fprintf(os.Stderr, "rex: "+f+"\n", a...)
	os.Exit(code)
}
