package setup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/moyaicloud/sneechbot/internal/app"
)

// system is the server that is being set up. Tests replace it with a folder
// and made-up commands.
type system struct {
	root     string                                            // in front of every path, "" on a real server
	run      func(name string, args ...string) (string, error) // runs a command and returns what it printed
	readable func(path string) bool                            // may the service read this file?
	session  func() string                                     // SSH_CONNECTION of whoever runs the setup
	ownAddrs func() []string
	now      func() time.Time
}

func thisServer() *system {
	// After `su` on Debian, the PATH lacks the folders of ufw and useradd.
	_ = os.Setenv("PATH", os.Getenv("PATH")+":/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin")
	return &system{run: command, readable: readableByService, session: sshConnection, ownAddrs: app.OwnAddrs, now: time.Now}
}

func (s *system) path(p string) string { return filepath.Join(s.root, p) }

func (s *system) exists(p string) bool {
	_, err := os.Stat(s.path(p))
	return err == nil
}

// command runs a program and returns its output, in English.
func command(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANGUAGE=C")
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, text)
	}
	return text, nil
}

// serviceGroups are the groups that let the service read logs.
var serviceGroups = []string{"adm", "systemd-journal"}

// readableByService lets the system itself decide, as a user without rights
// in the groups of the service.
func readableByService(path string) bool {
	cred := &syscall.Credential{Uid: 65534, Gid: 65534} // nobody, until the service's user exists
	if u, err := user.Lookup(serviceUser); err == nil {
		uid, _ := strconv.ParseUint(u.Uid, 10, 32)
		gid, _ := strconv.ParseUint(u.Gid, 10, 32)
		cred.Uid, cred.Gid = uint32(uid), uint32(gid)
	}
	for _, name := range serviceGroups {
		if g, err := user.LookupGroup(name); err == nil {
			gid, _ := strconv.ParseUint(g.Gid, 10, 32)
			cred.Groups = append(cred.Groups, uint32(gid))
		}
	}
	cmd := exec.Command("test", "-r", path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	return cmd.Run() == nil
}

// sshConnection finds SSH_CONNECTION ("client port server port"). sudo drops
// it, so the programs around this one are asked too.
func sshConnection() string {
	if v := os.Getenv("SSH_CONNECTION"); v != "" {
		return v
	}
	for pid := os.Getppid(); pid > 1; {
		env, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
		for kv := range strings.SplitSeq(string(env), "\x00") {
			if v, ok := strings.CutPrefix(kv, "SSH_CONNECTION="); ok {
				return v
			}
		}
		stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)) // "pid (name) state parent ..."
		f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
		if len(f) < 2 {
			break
		}
		pid, _ = strconv.Atoi(f[1])
	}
	return ""
}

// listening returns the TCP ports in use, and whether other computers can
// reach them.
func (s *system) listening() map[int]bool {
	ports := map[int]bool{}
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, _ := os.ReadFile(s.path(file))
		for line := range strings.Lines(string(data)) {
			f := strings.Fields(line) // number, local address, remote address, state ...
			if len(f) < 4 || f[3] != "0A" {
				continue // not listening
			}
			addr, hex, _ := strings.Cut(f[1], ":")
			port, err := strconv.ParseInt(hex, 16, 32)
			if err != nil {
				continue
			}
			// The kernel writes 127.0.0.1 as 0100007F, and ::1 with the 1 in front, too.
			v4 := strings.TrimPrefix(addr, "0000000000000000FFFF0000")
			local := len(v4) == 8 && strings.HasSuffix(v4, "7F") || addr == "00000000000000000000000001000000"
			ports[int(port)] = ports[int(port)] || !local
		}
	}
	return ports
}
