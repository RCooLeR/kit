package sqlengine

import (
	"fmt"
	"strconv"
	"strings"
)

// Bind rewrites `?` placeholders to PostgreSQL's `$1`, `$2`, ... and returns the query unchanged
// for MySQL and MariaDB. Question marks inside quotes and comments stay as they are. Outside
// them `??` stands for one literal question mark, which PostgreSQL's jsonb operators need.
func (e Engine) Bind(query string) string {
	if e != PostgreSQL || !strings.Contains(query, "?") {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 16)
	for i, count := 0, 0; i < len(query); {
		if end, _, _ := e.region(query, i); end > i {
			out.WriteString(query[i:end])
			i = end
			continue
		}
		switch {
		case query[i] != '?':
			out.WriteByte(query[i])
			i++
		case strings.HasPrefix(query[i:], "??"):
			out.WriteByte('?')
			i += 2
		default:
			count++
			out.WriteByte('$')
			out.WriteString(strconv.Itoa(count))
			i++
		}
	}
	return out.String()
}

// SplitStatements cuts a script into its statements at the semicolons outside quotes and
// comments. Statements come back without the semicolon and without surrounding space and leading
// comments; a script of comments only has no statements. Bodies that hold bare semicolons
// (MySQL routines and triggers, SQL-standard PostgreSQL function bodies) are not supported;
// dollar-quoted PostgreSQL bodies are.
func (e Engine) SplitStatements(script string) ([]string, error) {
	var statements []string
	start := -1 // where the current statement began, or -1 before its first character
	finish := func(end int) {
		if start >= 0 {
			statements = append(statements, strings.TrimSpace(script[start:end]))
		}
		start = -1
	}
	for i := 0; i < len(script); {
		end, comment, err := e.region(script, i)
		if err != nil {
			line := 1 + strings.Count(script[:i], "\n")
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if end > i {
			if start < 0 && !comment {
				start = i
			}
			i = end
			continue
		}
		switch {
		case script[i] == ';':
			finish(i)
		case start < 0 && !isSpace(script[i]):
			start = i
		}
		i++
	}
	finish(len(script))
	return statements, nil
}

// region returns the end of the quoted text or comment that begins at position i, or i when none
// begins there. An unterminated region ends with the text and is an error.
func (e Engine) region(text string, i int) (end int, comment bool, err error) {
	rest := text[i:]
	switch text[i] {
	case '\'':
		return e.quoted(text, i, e.MySQLFamily() || isEscapeString(text, i))
	case '"':
		return e.quoted(text, i, e.MySQLFamily())
	case '`':
		if e.MySQLFamily() {
			return e.quoted(text, i, false)
		}
	case '#':
		if e.MySQLFamily() {
			return lineEnd(text, i), true, nil
		}
	case '-':
		// MySQL reads `--` as a comment only when space or the end of the text follows.
		if strings.HasPrefix(rest, "--") && (e == PostgreSQL || len(rest) == 2 || isSpace(rest[2])) {
			return lineEnd(text, i), true, nil
		}
	case '/':
		if strings.HasPrefix(rest, "/*") {
			return e.blockComment(text, i)
		}
	case '$':
		if e == PostgreSQL {
			return dollarQuoted(text, i)
		}
	}
	return i, false, nil
}

// quoted finds the end of text quoted by the character at i. A doubled quote needs no special
// care: it ends one region and starts the next.
func (e Engine) quoted(text string, i int, backslash bool) (int, bool, error) {
	for j := i + 1; j < len(text); j++ {
		switch {
		case backslash && text[j] == '\\':
			j++
		case text[j] == text[i]:
			return j + 1, false, nil
		}
	}
	return len(text), false, fmt.Errorf("unterminated %c", text[i])
}

// blockComment finds the end of the comment at i. PostgreSQL nests them. MySQL executes the
// content of /*! ... */ and reads hints from /*+ ... */, so those are not comments.
func (e Engine) blockComment(text string, i int) (int, bool, error) {
	comment := !e.MySQLFamily() || (!strings.HasPrefix(text[i:], "/*!") && !strings.HasPrefix(text[i:], "/*+") &&
		!strings.HasPrefix(text[i:], "/*M!"))
	depth := 0
	for j := i; j < len(text); {
		switch {
		case strings.HasPrefix(text[j:], "/*") && (j == i || e == PostgreSQL):
			depth++
			j += 2
		case strings.HasPrefix(text[j:], "*/"):
			depth--
			j += 2
			if depth == 0 {
				return j, comment, nil
			}
		default:
			j++
		}
	}
	return len(text), comment, fmt.Errorf("unterminated /*")
}

// dollarQuoted finds the end of a $$ or $tag$ string at i. A `$` inside an identifier and a `$1`
// parameter start none.
func dollarQuoted(text string, i int) (int, bool, error) {
	if i > 0 && isIdentifier(text[i-1]) {
		return i, false, nil
	}
	j := i + 1
	for j < len(text) && isIdentifier(text[j]) && text[j] != '$' {
		j++
	}
	if j == len(text) || text[j] != '$' || (j > i+1 && text[i+1] >= '0' && text[i+1] <= '9') {
		return i, false, nil
	}
	tag := text[i : j+1]
	length := strings.Index(text[j+1:], tag)
	if length < 0 {
		return len(text), false, fmt.Errorf("unterminated %s", tag)
	}
	return j + 1 + length + len(tag), false, nil
}

// isEscapeString reports whether the quote at i opens a PostgreSQL E'...' string.
func isEscapeString(text string, i int) bool {
	return i > 0 && (text[i-1] == 'e' || text[i-1] == 'E') && (i == 1 || !isIdentifier(text[i-2]))
}

func lineEnd(text string, i int) int {
	if length := strings.IndexByte(text[i:], '\n'); length >= 0 {
		return i + length + 1
	}
	return len(text)
}

func isSpace(c byte) bool {
	return c == ' ' || (c >= '\t' && c <= '\r')
}

func isIdentifier(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || (c >= '0' && c <= '9') || (c|0x20 >= 'a' && c|0x20 <= 'z')
}
