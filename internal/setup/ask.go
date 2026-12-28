package setup

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// errStopped means that the owner ended the setup with Ctrl+D.
var errStopped = errors.New("stopped, and nothing was changed. To start over, run the same command again")

// asker asks questions on the terminal. After an error, every question gets
// an empty answer, so it is enough to look at err from time to time.
type asker struct {
	in     *bufio.Reader
	out    io.Writer
	hidden func() (string, error) // reads a line without showing it
	yes    bool                   // nobody is there: the recommended answers apply
	err    error
}

func (a *asker) say(format string, args ...any) { fmt.Fprintf(a.out, format+"\n", args...) }

// note prints something that the owner should know, in lines of up to 78
// characters. An indented line stays whole: it's a command or a link to copy.
func (a *asker) note(text string) {
	a.say("")
	for line := range strings.SplitSeq("Note: "+text, "\n") {
		if strings.HasPrefix(line, " ") {
			a.say("  %s", line)
			continue
		}
		out := " "
		for _, word := range strings.Fields(line) {
			if len(out)+len(word) > 77 {
				a.say("%s", out)
				out = " "
			}
			out += " " + word
		}
		a.say("%s", out)
	}
}

// line asks for some text. Enter alone gives "".
func (a *asker) line(question string) string {
	return a.read(question, func() (string, error) { return a.in.ReadString('\n') })
}

// secret asks for something that nobody should see on the screen.
func (a *asker) secret(question string) string {
	return a.read(question, func() (string, error) {
		s, err := a.hidden()
		fmt.Fprintln(a.out) // the Enter wasn't shown either
		return s, err
	})
}

func (a *asker) read(question string, read func() (string, error)) string {
	if a.yes || a.err != nil {
		return ""
	}
	fmt.Fprint(a.out, "   "+question+" ")
	s, err := read()
	if err != nil {
		fmt.Fprintln(a.out)
		a.err = errStopped
		return ""
	}
	return strings.TrimSpace(s)
}

// ask is confirm for a question that stands on its own.
func (a *asker) ask(question string, recommended bool) bool {
	if !a.yes {
		a.say("")
	}
	return a.confirm(question, recommended)
}

// confirm asks a yes-or-no question. Enter alone means the recommended answer.
func (a *asker) confirm(question string, recommended bool) bool {
	choices := "[Y/n]"
	if !recommended {
		choices = "[y/N]"
	}
	for {
		switch strings.ToLower(a.line(question + " " + choices)) {
		case "":
			return recommended
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
		a.say("   Please answer y or n.")
	}
}
