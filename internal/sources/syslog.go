package sources

import (
	"regexp"
	"strconv"
	"strings"
	"time"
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

// syslogTime reads the time at the start of a syslog line. Newer rsyslog
// versions write "2026-12-03T14:06:23.123456+01:00", older ones "Dec  3
// 14:06:23", which has no year and is in the server's time zone.
func syslogTime(line string, now time.Time) (time.Time, bool) {
	first, _, _ := strings.Cut(line, " ")
	if t, err := time.Parse(time.RFC3339, first); err == nil {
		return t, true
	}
	const layout = "Jan _2 15:04:05"
	t, err := time.Parse(layout, line[:min(len(line), len(layout))])
	if err != nil {
		return time.Time{}, false
	}
	in := func(year int) time.Time {
		return time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.Local)
	}
	year := now.Local().Year()
	if in(year).After(now.Add(24 * time.Hour)) { // December, read in January
		year--
	}
	return in(year), true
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
