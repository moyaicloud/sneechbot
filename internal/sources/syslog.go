package sources

import (
	"regexp"
	"strconv"
	"strings"
)

// splitSyslog splits a syslog line into the name of the program that wrote
// it, without its process ID, and the message.
//
// Only the header says which program it was. What a client sends, such as a
// username or a mail server's HELO name, is part of a message, and could
// contain a copy of another program's line that blames someone else's
// address or fakes a successful login. Looking for a program or a message
// anywhere in the line would fall for that.
func splitSyslog(line string) (program, msg string, ok bool) {
	// The header itself has no colon followed by a space.
	head, msg, ok := strings.Cut(line, ": ")
	if !ok {
		return "", "", false
	}
	program = head[strings.LastIndexByte(head, ' ')+1:]
	if i := strings.IndexByte(program, '['); i >= 0 {
		program = program[:i]
	}
	return program, msg, true
}

// repeatedMsg is what rsyslog writes when a program logs the same message
// several times in a row (the default on Ubuntu): the message once, then this
// line for the repeats.
var repeatedMsg = regexp.MustCompile(`^message repeated (\d+) times: \[ (.*)\]$`)

// maxRepeat bounds how many events a single line can stand for.
const maxRepeat = 1000

// unrepeat returns the message itself, and how often it was logged.
func unrepeat(msg string) (string, int) {
	msg = strings.TrimSpace(msg)
	if !strings.HasPrefix(msg, "message repeated ") {
		return msg, 1
	}
	m := repeatedMsg.FindStringSubmatch(msg)
	if m == nil {
		return msg, 1
	}
	return strings.TrimSpace(m[2]), parseCount(m[1])
}

// parseCount reads a number of events from a log line, between 1 and
// maxRepeat.
func parseCount(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil && len(s) > 4 {
		n = maxRepeat // too long for an int
	}
	return min(max(n, 1), maxRepeat)
}
