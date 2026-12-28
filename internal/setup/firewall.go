package setup

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// firewall is what stands between the internet and the decoys.
type firewall struct {
	kind     string         // ufw, firewalld, iptables, nftables, or "" if nothing blocks the decoys
	chain    string         // nftables: family, table and chain, such as "inet filter input"
	open     func(int) bool // whether UFW lets a port through
	quiet    bool           // UFW doesn't log what it blocks
	prefixes []string       // what other firewalls write in front of blocked connections
}

const (
	ufw       = "UFW"
	firewalld = "firewalld"
	iptables  = "iptables"
	nftables  = "nftables"
)

func (s *system) findFirewall() *firewall {
	if status, err := s.run("ufw", "status", "verbose"); err == nil && strings.Contains(status, "Status: active") {
		return &firewall{kind: ufw, quiet: strings.Contains(status, "Logging: off"), open: ufwOpen(status)}
	}
	rules, _ := s.run("iptables", "-S")
	set, _ := s.run("nft", "list", "ruleset")
	fw := &firewall{}
	if state, err := s.run("firewall-cmd", "--state"); err == nil && state == "running" {
		fw.kind = firewalld
	} else if iptablesBlocks.MatchString(rules) {
		fw.kind = iptables
	} else if fw.chain = blockingChain(set); fw.chain != "" {
		fw.kind = nftables
	} else {
		return fw
	}
	for _, m := range blockPrefix.FindAllStringSubmatch(rules+"\n"+set, -1) {
		if p := strings.TrimSpace(cmp.Or(m[1], m[2])); !slices.Contains(fw.prefixes, p) {
			fw.prefixes = append(fw.prefixes, p)
		}
	}
	return fw
}

var (
	// iptablesBlocks finds a rule that blocks everyone, not only one address.
	iptablesBlocks = regexp.MustCompile(`(?m)^-P INPUT DROP|^-A INPUT( -i \S+)?( -p tcp)?( -m tcp)?( -m comment --comment ("[^"]*"|\S+))? -j (DROP|REJECT)`)
	// blockPrefix finds rules that log blocked connections, by the name that
	// their owner gave them.
	blockPrefix = regexp.MustCompile(`log[- ]prefix (?:"([^"\n]*(?i:drop|block|deny|denied|reject)[^"\n]*)"|(\S*(?i:drop|block|deny|denied|reject)\S*))`)
)

// ufwOpen reads the rules that let everyone in, such as
// "23,2222:2230/tcp ALLOW IN Anywhere".
func ufwOpen(status string) func(int) bool {
	if strings.Contains(status, "Default: allow (incoming)") {
		return func(int) bool { return true }
	}
	rule := regexp.MustCompile(`(?m)^([\d,:]+)(?:/tcp)?(?: \([^)]+\))?\s+(?:ALLOW|LIMIT)(?: IN)?\s+Anywhere\s*(?:#.*)?$`)
	var ranges [][2]int
	for _, m := range rule.FindAllStringSubmatch(status, -1) {
		for part := range strings.SplitSeq(m[1], ",") {
			from, to, isRange := strings.Cut(part, ":")
			if !isRange {
				to = from
			}
			a, _ := strconv.Atoi(from)
			b, _ := strconv.Atoi(to)
			ranges = append(ranges, [2]int{a, b})
		}
	}
	return func(port int) bool {
		return slices.ContainsFunc(ranges, func(r [2]int) bool { return r[0] <= port && port <= r[1] })
	}
}

// blockingChain finds the chain of an nftables ruleset that drops incoming
// connections, or "". What fail2ban drops doesn't count: it only bans single
// addresses.
func blockingChain(ruleset string) string {
	table, chain, input := "", "", false
	for line := range strings.Lines(ruleset) {
		f := strings.Fields(line)
		switch {
		case len(f) == 4 && f[0] == "table":
			table = f[1] + " " + f[2]
		case len(f) == 3 && f[0] == "chain":
			chain, input = f[1], false
		case strings.Contains(line, "hook input"):
			input = !strings.Contains(table, "f2b")
			if input && strings.Contains(line, "policy drop") {
				return table + " " + chain
			}
		case input && slices.ContainsFunc(f, isAny("drop", "reject")) &&
			!slices.ContainsFunc(f, isAny("saddr", "daddr", "state", "sport", "dport", "type", "flags")):
			return table + " " + chain
		}
	}
	return ""
}

func isAny(words ...string) func(string) bool {
	return func(w string) bool { return slices.Contains(words, w) }
}

// openCommands are what the owner has to run for firewalls that the setup
// doesn't touch itself, because their rules can be in many places.
func (fw *firewall) openCommands(ports []int) []string {
	list := joinPorts(ports, ",")
	switch fw.kind {
	case firewalld:
		add := ""
		for _, p := range ports {
			add += fmt.Sprintf(" --add-port=%d/tcp", p)
		}
		return []string{"sudo firewall-cmd --permanent" + add, "sudo firewall-cmd --reload"}
	case iptables:
		return []string{"sudo iptables -I INPUT -p tcp -m multiport --dports " + list + " -j ACCEPT",
			"sudo netfilter-persistent save   # after a reboot too (package iptables-persistent)"}
	case nftables:
		return []string{"sudo nft insert rule " + fw.chain + " tcp dport { " + joinPorts(ports, ", ") + " } accept",
			"# until the next reboot. To keep it, add the same to your rules, usually /etc/nftables.conf"}
	}
	return nil
}

func joinPorts(ports []int, sep string) string {
	var out []string
	for _, p := range ports {
		out = append(out, strconv.Itoa(p))
	}
	return strings.Join(out, sep)
}
