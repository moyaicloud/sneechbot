// Package setup installs sneechbot as a systemd service. On a new server it
// finds the logs, asks what it can't find out by itself, and writes the
// settings. Where settings exist already, it updates the program and leaves
// them alone.
package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/moyaicloud/sneechbot/internal/abuseipdb"
	"github.com/moyaicloud/sneechbot/internal/config"
	"github.com/moyaicloud/sneechbot/internal/detect"
	"github.com/moyaicloud/sneechbot/internal/notify"
)

// Options say how to run the setup.
type Options struct {
	Version string
	Yes     bool // ask nothing and take the recommended answers
	// TestKey tries whether an AbuseIPDB key may look addresses up and report.
	TestKey func(ctx context.Context, a config.AbuseIPDB) error
}

// Run sets sneechbot up, or updates it.
func Run(o Options) error {
	if os.Geteuid() != 0 {
		return errors.New("the setup installs a service, so it needs root: run it with sudo")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("this server doesn't run systemd. sneechbot also runs in Docker: " + docs + "SETUP.md#appendix-a-docker-instead-of-systemd")
	}
	program, err := os.Executable()
	if err != nil {
		return err
	}
	s := &setup{Options: o, sys: thisServer(), program: program, poll: 500 * time.Millisecond}
	s.in, s.out, s.yes = bufio.NewReader(os.Stdin), os.Stdout, o.Yes
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		state, err := term.GetState(fd)
		if err != nil {
			return err
		}
		s.hidden = func() (string, error) {
			b, err := term.ReadPassword(fd)
			return string(b), err
		}
		// Ctrl+C while a secret is typed must not leave the terminal mute.
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		go func() {
			<-stop
			_ = term.Restore(fd, state)
			fmt.Println("\nStopped. To start over, run the same command again.")
			os.Exit(130)
		}()
	} else if !s.yes {
		if !s.sys.exists(configFile) {
			return errors.New("there is no terminal to ask questions in. Connect with `ssh -t`, or take the recommended " +
				"answers with `sneechbot setup -yes` (or `sudo sh -s -- -yes` at the end of the install command)")
		}
		s.yes = true // an update needs no answers
	}
	return s.run(context.Background())
}

type setup struct {
	Options
	asker
	sys     *system
	program string            // the running program's file
	steps   int               // numbered parts of the dialog so far
	secrets map[string]string // the ones that belong into the env file and aren't there yet
	later   []change          // what the owner agreed to, besides the installation
	poll    time.Duration     // how often status looks
}

// change is a command to run once all questions are answered.
type change struct {
	command []string
	done    string // what to say afterwards
}

// step starts a numbered part of the dialog.
func (s *setup) step(title string) {
	s.steps++
	s.say("\n%d. %s", s.steps, title)
}

func (s *setup) run(ctx context.Context) error {
	fresh := !s.sys.exists(configFile)
	active := s.sys.active()
	if fresh && active { // it holds the decoy ports, and nobody knows with which settings
		return fmt.Errorf("sneechbot is running here, but not with %s. Stop it first with "+
			"`sudo systemctl stop %s`, then start the setup again", configFile, service)
	}
	if err := config.LoadEnvFile(s.sys.path(envFile)); err != nil {
		return err
	}
	old, _ := s.sys.run(binary, "version")
	if old = strings.TrimPrefix(old, "sneechbot "); old == "" || old == s.Version {
		s.say("sneechbot %s", s.Version)
	} else {
		s.say("sneechbot %s (so far: %s)", s.Version, old)
	}

	cfg := config.Default()
	var notes []string
	fw := s.sys.findFirewall()
	if fresh {
		cfg.ApplyEnv()
		f := s.sys.look(cfg, fw)
		notes = f.notes
		s.say("\nOn this server:")
		for _, r := range f.rows {
			s.say("  %-13s %s", r[0], r[1])
		}
	} else {
		var err error
		if cfg, err = config.Load(s.sys.path(configFile)); err != nil {
			return fmt.Errorf("the settings in %s have a problem, so nothing was changed: %w", configFile, err)
		}
		s.say("Your settings in %s stay as they are.", dir)
		notes = append(cfg.Notes(), s.outdated(cfg)...)
	}
	for _, n := range notes {
		s.note(n)
	}

	// First all questions, then the changes: stopping halfway does no harm.
	known := secrets(cfg)
	if fresh {
		clear(known) // they may come from the environment, and are not saved yet
	}
	if cfg.AbuseIPDB.APIKey == "" {
		s.key(ctx, &cfg.AbuseIPDB)
	}
	if fresh {
		s.publicAddress(&cfg.AbuseIPDB)
		s.dryRun(&cfg.AbuseIPDB)
	}
	if len(notify.Services(&cfg.Notify)) == 0 {
		s.alerts(ctx, &cfg.Notify, fresh)
	}
	if cfg.Sources.Honeypot.Enabled {
		s.decoys(cfg, fw, fresh)
	}
	if fresh && fw.quiet && s.ask("UFW doesn't log what it blocks, so the dashboard can't show it. Turn that on?", true) {
		s.later = append(s.later, change{[]string{"ufw", "logging", "low"}, "UFW logs what it blocks"})
	}
	// With -yes, a service that its owner stopped stays stopped.
	start := fresh || active || s.ask("sneechbot isn't running. Start it now, and after every reboot?", !s.yes)
	if s.err != nil {
		return s.err
	}

	s.secrets = secrets(cfg)
	maps.DeleteFunc(s.secrets, func(name, value string) bool { return value == known[name] })

	if fresh {
		s.say("\nInstalling:")
	} else {
		s.say("\nUpdating:")
	}
	if err := s.install(cfg, fresh); err != nil {
		return err
	}
	if !start {
		s.say("\nsneechbot isn't running. To start it: sudo systemctl enable --now %s", service)
		return nil
	}
	if err := s.start(active); err != nil {
		return err
	}
	if err := s.status(ctx, cfg); err != nil {
		return err
	}
	if fresh {
		s.nextSteps(cfg)
	}
	return nil
}

// outdated tells about settings that keep something new away from the owner.
func (s *setup) outdated(cfg *config.Config) []string {
	var out []string
	if text, _ := os.ReadFile(s.sys.path(configFile)); !dryRunLine.Match(text) {
		out = append(out, "your settings don't mention dry_run, so this is a dry run: nothing is sent. (It used "+
			"to be the other way round.) To report, add the line `dry_run: false` under `abuseipdb:`.")
	}
	h := &cfg.Sources.Honeypot
	var missing []int
	for _, p := range config.Default().Sources.Honeypot.Ports {
		if !slices.Contains(h.SkipPorts, p.Port) && !slices.ContainsFunc(h.Ports, func(q config.HoneypotPort) bool { return q.Port == p.Port }) {
			missing = append(missing, p.Port)
		}
	}
	if h.Enabled && len(missing) > 0 {
		out = append(out, fmt.Sprintf("there are decoys that you don't have: ports %s. Your settings have a list of "+
			"their own. To get these and all future ones, delete `ports:` and the list below it from the "+
			"honeypot part of %s, and run `sudo sneechbot setup` again.\n"+
			"To keep some of them closed, write for example: skip_ports: [%d]", joinPorts(missing, ", "), configFile, missing[0]))
	}
	return out
}

var dryRunLine = regexp.MustCompile(`(?m)^[^#\n]*\bdry_run\s*:`)

// ---- the questions ----

func (s *setup) key(ctx context.Context, a *config.AbuseIPDB) {
	if s.yes {
		s.note("there is no AbuseIPDB key, so nothing can be reported. `sudo sneechbot setup` asks for it.")
		return
	}
	s.step("Your AbuseIPDB key")
	s.say("   Create one for free at https://www.abuseipdb.com/account/api and paste it here.\n" +
		"   Without a key, sneechbot can't report anything and only shows what it finds.")
	for s.err == nil {
		try := *a
		try.APIKey = s.secret("Key (it stays invisible; Enter to add it later):")
		if try.APIKey == "" {
			s.say("   No key. To add it later, run `sudo sneechbot setup` again.")
			return
		}
		if strings.ContainsFunc(try.APIKey, func(r rune) bool { return r <= ' ' || r > '~' }) {
			s.say("   That's not a key: it has only letters and digits. Please copy it again.")
			continue
		}
		s.say("   Trying it ...")
		err := s.TestKey(ctx, try)
		if abuseipdb.IsAuth(err) {
			s.say("   AbuseIPDB doesn't accept this key. Please copy it again.\n   (%v)", err)
			continue
		}
		*a = try
		if err != nil {
			s.say("   The key couldn't be tried now: %v.\n   sneechbot will use it anyway. To try it again later: sudo sneechbot verify report", err)
			return
		}
		s.say("   OK, the key works.")
		return
	}
}

// publicAddress asks for the address that a cloud server doesn't know itself.
// It could appear in a report, as part of what an attacker sent.
func (s *setup) publicAddress(a *config.AbuseIPDB) {
	for _, addr := range s.sys.ownAddrs() {
		if ip, err := netip.ParseAddr(addr); err == nil && detect.IsReportable(ip) {
			return // it does know, and keeps it out of reports by itself
		}
	}
	if s.yes {
		s.note("this server doesn't know its public address. Add it to " + configFile + ", under " +
			"`abuseipdb:`, so that it never appears in a report: redact: [<the address>]")
		return
	}
	s.step("This server's public address")
	s.say("   The server doesn't know its own public address. That's usual at AWS, Google Cloud,\n" +
		"   Azure and Oracle, and behind a router. If you enter it here, sneechbot keeps it\n" +
		"   out of every report.")
	for s.err == nil {
		answer := s.line("Public address (Enter to skip):")
		if answer == "" {
			return
		}
		if ip, err := netip.ParseAddr(answer); err == nil && detect.IsReportable(ip) {
			a.Redact = append(a.Redact, ip.String())
			return
		}
		s.say("   That's not a public IP address.")
	}
}

func (s *setup) dryRun(a *config.AbuseIPDB) {
	a.DryRun = true
	if s.yes || a.APIKey == "" { // without a key, nothing can be sent anyway
		return
	}
	s.step("Dry run")
	s.say("   For the first days, sneechbot can show you what it would report without sending\n" +
		"   anything. That's the safe way to start.")
	a.DryRun = s.confirm("Start with a dry run?", true)
}

// decoys makes sure that attackers can reach the decoys. It asks before it
// opens ports in UFW.
func (s *setup) decoys(cfg *config.Config, fw *firewall, fresh bool) {
	var ports, closed []int
	for _, p := range cfg.Sources.Honeypot.Ports {
		if slices.Contains(cfg.Sources.Honeypot.SkipPorts, p.Port) {
			continue
		}
		ports = append(ports, p.Port)
		if fw.kind == ufw && !fw.open(p.Port) {
			closed = append(closed, p.Port)
		}
	}
	allow := change{[]string{"ufw", "allow", joinPorts(closed, ",") + "/tcp", "comment", "sneechbot decoys"},
		"UFW lets " + joinPorts(closed, ", ") + " through"}
	switch {
	case fw.kind == ufw && len(closed) == 0, fw.kind != ufw && !fresh:
		return // done, or explained the first time
	case s.yes && fw.kind == ufw && fresh:
		s.later = append(s.later, allow)
		return
	case s.yes && fw.kind == ufw: // an update opens nothing by itself
		s.note(fmt.Sprintf("UFW blocks these decoy ports: %s. To open them:\n  sudo ufw allow %s/tcp comment 'sneechbot decoys'",
			joinPorts(closed, ", "), joinPorts(closed, ",")))
		return
	}
	s.step("Decoy ports")
	s.say("   sneechbot catches port scanners with decoys: ports that look open, with nothing\n" +
		"   behind them. The firewall has to let attackers through to them. (Your hosting\n" +
		"   company may write to you about port 23, telnet. It's only the decoy.)")
	switch fw.kind {
	case ufw:
		if s.confirm(fmt.Sprintf("Open %s in UFW?", joinPorts(closed, ", ")), true) {
			s.later = append(s.later, allow)
		} else {
			s.say("   All right, they stay closed. No attacker reaches these decoys then.")
		}
	case "":
		s.say("   This server has no firewall that blocks them.")
	default:
		s.say("   This server uses %s. To open them there, run this yourself:\n", fw.kind)
		for _, line := range fw.openCommands(ports) {
			s.say("     %s", line)
		}
		s.say("")
	}
	s.say("   If your hosting company has a firewall of its own, such as security groups at AWS,\n"+
		"   open these ports there, too: %s", joinPorts(ports, ", "))
}

func (s *setup) nextSteps(cfg *config.Config) {
	user := os.Getenv("SUDO_USER")
	if user == "" {
		user = "root"
	}
	server, port := "<your-server>", ""
	if f := strings.Fields(s.sys.session()); len(f) == 4 {
		if ip, err := netip.ParseAddr(f[2]); err == nil && detect.IsReportable(ip) {
			server = ip.Unmap().String()
		} else if len(cfg.AbuseIPDB.Redact) > 0 {
			server = cfg.AbuseIPDB.Redact[0]
		}
		if f[3] != "22" {
			port = "-p " + f[3] + " "
		}
	}
	web := config.ListenPort(cfg.Web.Listen)
	s.say("\nTo see the dashboard, run this on your own computer, leave the window open, and go\n"+
		"to http://127.0.0.1:%d\n\n  ssh %s-L %d:127.0.0.1:%d %s@%s\n", web, port, web, web, user, server)
	if cfg.AbuseIPDB.DryRun {
		s.say("This is a dry run: nothing is sent yet. Once the reports on the dashboard look\n"+
			"right, change dry_run to false in %s and restart sneechbot:\n\n"+
			"  sudo nano %s\n  sudo systemctl restart %s", configFile, configFile, service)
	}
}
