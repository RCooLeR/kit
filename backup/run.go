package backup

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// FailureCode is how a tool failed.
type FailureCode string

// Tool failure categories describe what stopped a copy.
const (
	// NoConnection means that the database did not answer, or that the connection broke.
	NoConnection FailureCode = "no_connection"
	// NotAllowed means that the database does not let the user in, or does not let them read or write a table.
	NotAllowed FailureCode = "not_allowed"
	// SchemaChanged means that somebody has changed a table while it was copied. Another try can work.
	SchemaChanged FailureCode = "schema_changed"
	// Killed means that something has ended the tool: the system, for example, when there is too little memory.
	Killed FailureCode = "killed"
	// Stalled means that nothing came from the tool for a long time.
	Stalled     FailureCode = "stalled"
	OtherReason FailureCode = "other"
)

// ToolError is a tool that did not come to its end.
type ToolError struct {
	Tool string
	Code FailureCode
	// Exit is the exit code, or -1 when there is none.
	Exit int
	// Said is what the tool wrote last, without what stands in quotes when that can be data.
	Said string
}

func (e *ToolError) Error() string {
	text := fmt.Sprintf("%s failed: %s, exit code %d", e.Tool, e.Code, e.Exit)
	if e.Said != "" {
		text += ": " + e.Said
	}
	return text
}

const (
	// stallLimit is how long a tool may take without reading or writing anything. Before a dump begins it only waits for
	// locks, for which it has a limit of its own.
	stallLimit = 15 * time.Minute
	// loadStallLimit is the same for loading a copy: PostgreSQL reads nothing any more while it builds the indexes.
	loadStallLimit = 6 * time.Hour
	// endPatience is how long a tool that was told to end still has before its pipes are closed.
	endPatience = 10 * time.Second
	keptMessage = 4 << 10
)

// errStalled is the cause of the end of a tool that does nothing.
var errStalled = errors.New("the tool did nothing for a long time")

// invocation is one run of a tool.
type invocation struct {
	path, name string
	arguments  []string
	connection connection
	// hidesData says that the messages of the tool can quote what is in the database.
	hidesData bool
	// stall is stallLimit, but for tests.
	stall time.Duration
}

// run starts a tool without a shell and waits for its end. The error is that of ctx, that of from or to, or a *ToolError.
func (i invocation) run(ctx context.Context, from io.Reader, to io.Writer) error {
	secret, err := namelessFile(i.connection.secret)
	if err != nil {
		return err
	}
	defer secret.Close()
	if i.stall == 0 {
		i.stall = stallLimit
	}
	running, end := context.WithCancelCause(ctx)
	defer end(nil)
	var moved atomic.Int64
	go watch(running, &moved, i.stall, func() { end(errStalled) })

	//nolint:gosec // G204: tool paths come from the operator and arguments go directly to the tool.
	command := exec.CommandContext(running, i.path, i.arguments...)
	command.Env, command.ExtraFiles, command.WaitDelay = toolEnvironment(i.connection.environment...), []*os.File{secret}, endPatience
	said := &lastWords{}
	command.Stderr = said
	input, output := &attended{reader: from, moved: &moved}, &attended{writer: to, moved: &moved}
	if from != nil {
		command.Stdin = input
	}
	if to != nil {
		command.Stdout = output
	}
	err = command.Run()
	switch {
	case ctx.Err() != nil:
		return context.Cause(ctx)
	// When this program could not write, the tool only noticed that nobody listens any more.
	case output.err != nil:
		return output.err
	case input.err != nil:
		return input.err
	case err == nil:
		return nil
	case errors.Is(context.Cause(running), errStalled):
		return &ToolError{Tool: i.name, Code: Stalled, Exit: -1}
	}
	failure := &ToolError{Tool: i.name, Code: OtherReason, Exit: -1, Said: said.text(i.hidesData)}
	exited, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		failure.Said = "it could not be started"
		return failure
	}
	failure.Exit, failure.Code = exited.ExitCode(), failureOf(string(said.kept))
	if status, ok := exited.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		failure.Code = Killed
	}
	return failure
}

// watch calls stalled when a counter stands still for too long.
func watch(ctx context.Context, moved *atomic.Int64, limit time.Duration, stalled func()) {
	ticker := time.NewTicker(limit)
	defer ticker.Stop()
	for last := moved.Load(); ; {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := moved.Load()
		if now == last {
			stalled()
			return
		}
		last = now
	}
}

// attended is one end of a pipe to a tool. It keeps the error of this program's side, which os/exec hides behind that of
// the tool.
type attended struct {
	reader io.Reader
	writer io.Writer
	moved  *atomic.Int64
	err    error
}

func (a *attended) Read(into []byte) (int, error) {
	n, err := a.reader.Read(into)
	a.moved.Add(int64(n))
	if err != nil && !errors.Is(err, io.EOF) {
		a.err = err
	}
	return n, err
}

func (a *attended) Write(data []byte) (int, error) {
	n, err := a.writer.Write(data)
	a.moved.Add(int64(n))
	if err != nil {
		a.err = err
	}
	return n, err
}

// lastWords keeps the end of what a tool says.
type lastWords struct{ kept []byte }

func (l *lastWords) Write(data []byte) (int, error) {
	l.kept = append(l.kept, data...)
	if more := len(l.kept) - keptMessage; more > 0 {
		l.kept = append(l.kept[:0], l.kept[more:]...)
	}
	return len(data), nil
}

var quotedText = regexp.MustCompile(`'[^']*'?|"[^"]*"?|\(.*\)=\(.*\)?`)

// text returns the last line with a few words of the tool for the log.
func (l *lastWords) text(hidesData bool) string {
	var last string
	for line := range strings.Lines(string(l.kept)) {
		line = strings.TrimSpace(line)
		// What follows these can be a whole row, or a statement with values.
		if hidesData && (strings.HasPrefix(line, "DETAIL:") || strings.HasPrefix(line, "CONTEXT:") ||
			strings.HasPrefix(line, "Command was:") || strings.HasPrefix(line, "LINE ")) {
			break
		}
		if strings.Contains(strings.ToLower(line), "error") {
			last = line
		}
	}
	if hidesData {
		last = quotedText.ReplaceAllString(last, "…")
	}
	if len(last) > 300 {
		last = strings.ToValidUTF8(last[:300], "")
	}
	return last
}

// What the tools say, in English because of LC_ALL. Those of MySQL and MariaDB have the numbers of their errors, and those of
// PostgreSQL only words.
var (
	errorNumber = regexp.MustCompile(`(?i)error:? (\d{4})\b`)

	failureNumbers = map[string]FailureCode{
		"2002": NoConnection, "2003": NoConnection, "2005": NoConnection, "2006": NoConnection,
		"2013": NoConnection, "2026": NoConnection, "2055": NoConnection,
		"1053": NoConnection, "1927": NoConnection, "1040": NoConnection, "1129": NoConnection, "1130": NotAllowed,
		"1044": NotAllowed, "1045": NotAllowed, "1142": NotAllowed, "1143": NotAllowed, "1227": NotAllowed, "1449": NotAllowed,
		"1412": SchemaChanged, "1146": SchemaChanged, "1054": SchemaChanged, "1932": SchemaChanged,
	}
	failureWords = []struct {
		words string
		code  FailureCode
	}{
		{"authentication failed", NotAllowed}, {"permission denied", NotAllowed},
		{"no pg_hba.conf entry", NotAllowed}, {"must be owner", NotAllowed},
		{"server closed the connection", NoConnection}, {"terminating connection", NoConnection},
		{"connection to server", NoConnection}, {"could not connect", NoConnection},
		{"connection not open", NoConnection}, {"no connection to the server", NoConnection},
		{"the database system is", NoConnection}, {"ssl syscall", NoConnection},
		{"could not receive data", NoConnection},
		{"does not exist", SchemaChanged}, {"could not obtain lock", SchemaChanged},
		{"canceling statement due to lock timeout", SchemaChanged}, {"cache lookup failed", SchemaChanged},
	}
)

func failureOf(said string) FailureCode {
	if found := errorNumber.FindStringSubmatch(said); found != nil {
		return cmp.Or(failureNumbers[found[1]], OtherReason)
	}
	said = strings.ToLower(said)
	for _, one := range failureWords {
		if strings.Contains(said, one.words) {
			return one.code
		}
	}
	return OtherReason
}
