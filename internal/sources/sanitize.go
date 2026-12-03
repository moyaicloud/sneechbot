package sources

import (
	"fmt"
	"strings"
)

// SanitizeText makes attacker-controlled bytes safe to store, show and send:
// printable ASCII is kept, \r \n \t are written as escapes, and every other
// byte becomes \xNN. The result is cut to max characters.
func SanitizeText(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		var piece string
		switch {
		case c == '\\':
			piece = `\\`
		case c == '\r':
			piece = `\r`
		case c == '\n':
			piece = `\n`
		case c == '\t':
			piece = `\t`
		case c >= 0x20 && c < 0x7f:
			piece = string(c)
		default:
			piece = fmt.Sprintf(`\x%02x`, c)
		}
		if b.Len()+len(piece) > max {
			b.WriteString("…")
			break
		}
		b.WriteString(piece)
	}
	return b.String()
}
