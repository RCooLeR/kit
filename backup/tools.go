package backup

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/RCooLeR/kit/sqlengine"
)

// Database is what is copied, or what a copy is loaded into.
type Database struct {
	Engine sqlengine.Engine
	// DSN is the connection string that the program itself uses, with everything that it says about TLS.
	DSN string
	// ToolsDir is the directory of the tools, or empty for those that the system finds.
	ToolsDir string
	// Apart begins the names of tables that belong to no copy, or is empty: such as those in which a program notes that it is
	// going back to a copy. No copy has them, Load does not mind them, and Clear leaves them where they are.
	Apart string
}

// ProblemCode is why the tools of a database cannot be used.
type ProblemCode string

// Problems with the installed tools and their connection settings.
const (
	// ToolMissing means that a tool is not there, and ToolUnusable that it does not start.
	ToolMissing  ProblemCode = "tool_missing"
	ToolUnusable ProblemCode = "tool_unusable"
	// ToolOfOther means that a tool belongs to MySQL and the server is MariaDB, or the other way round.
	ToolOfOther ProblemCode = "tool_of_other"
	// ToolTooOld means that the server is newer than the tool, which would not understand all of it.
	ToolTooOld ProblemCode = "tool_too_old"
	// SettingUnsupported means that the connection string has something that a tool cannot do in the same way.
	SettingUnsupported ProblemCode = "setting_unsupported"
	// NoTrustStore means that a tool has to check the certificate of the server, and there is no file with the
	// authorities that the system trusts.
	NoTrustStore ProblemCode = "no_trust_store"
)

// ProblemCodes lists all of them.
func ProblemCodes() []ProblemCode {
	return []ProblemCode{ToolMissing, ToolUnusable, ToolOfOther, ToolTooOld, SettingUnsupported, NoTrustStore}
}

// Problem is why no copy can be made or loaded, for whoever looks after the server. It is an error.
type Problem struct {
	Code ProblemCode
	// Tool is what the tool is called.
	Tool string
	// Found and Needed are versions, for a tool that is too old. Found is the vendor for ToolOfOther.
	Found, Needed string
	// Setting is the part of the connection string.
	Setting string
}

func (p *Problem) Error() string {
	switch p.Code {
	case ToolMissing:
		return fmt.Sprintf("the program %s is not installed on this server", p.Tool)
	case ToolUnusable:
		return fmt.Sprintf("the program %s does not start", p.Tool)
	case ToolOfOther:
		return fmt.Sprintf("the program %s is the one of %s, and the database is another one", p.Tool, p.Found)
	case ToolTooOld:
		return fmt.Sprintf("the program %s is release %s, and the database is release %s: it must not be older", p.Tool, p.Found, p.Needed)
	case SettingUnsupported:
		return fmt.Sprintf("%s cannot do what the connection string says about %s", p.Tool, p.Setting)
	case NoTrustStore:
		return fmt.Sprintf("%s has to check the certificate of the database, and there is no file "+
			"with the authorities that this server trusts: SSL_CERT_FILE can name one", p.Tool)
	}
	return string(p.Code)
}

// dumpTool and loadTool are the names of the two programs that the vendor of a database has for this.
func dumpTool(engine sqlengine.Engine) string {
	return map[sqlengine.Engine]string{sqlengine.PostgreSQL: "pg_dump",
		sqlengine.MySQL: "mysqldump", sqlengine.MariaDB: "mariadb-dump"}[engine]
}

func loadTool(engine sqlengine.Engine) string {
	return map[sqlengine.Engine]string{sqlengine.PostgreSQL: "pg_restore", sqlengine.MySQL: "mysql", sqlengine.MariaDB: "mariadb"}[engine]
}

const versionPatience = 10 * time.Second

// CheckTools looks whether both tools fit a server, before anybody relies on them. It needs the one for loading too: a
// copy that nobody can bring back is worth nothing. The error is only that of ctx.
func (d Database) CheckTools(ctx context.Context, server sqlengine.Server) ([]*Problem, error) {
	var problems []*Problem
	for _, name := range []string{dumpTool(d.Engine), loadTool(d.Engine)} {
		_, _, err := d.tool(ctx, name, server)
		if problem, ok := errors.AsType[*Problem](err); ok {
			problems = append(problems, problem)
		} else if err != nil {
			return nil, err
		}
	}
	if _, err := d.connection(); err != nil {
		problem, ok := errors.AsType[*Problem](err)
		if !ok {
			return nil, err
		}
		problems = append(problems, problem)
	}
	return problems, nil
}

// tool finds a program and asks which one it is. It returns the path and what the program calls itself. The error is a
// *Problem or that of ctx.
func (d Database) tool(ctx context.Context, name string, server sqlengine.Server) (path, version string, err error) {
	path = name
	if d.ToolsDir != "" {
		path = filepath.Join(d.ToolsDir, name)
	}
	if path, err = exec.LookPath(path); err != nil {
		return "", "", &Problem{Code: ToolMissing, Tool: name}
	}
	limited, cancel := context.WithTimeout(ctx, versionPatience)
	defer cancel()
	command := exec.CommandContext(limited, path, "--version")
	command.Env, command.WaitDelay = toolEnvironment(), time.Second
	output, err := command.Output()
	if ctx.Err() != nil {
		return "", "", context.Cause(ctx)
	}
	version, _, _ = strings.Cut(strings.TrimSpace(string(output)), "\n")
	vendor, major, minor, known := toolVersion(version)
	if err != nil || !known {
		return "", "", &Problem{Code: ToolUnusable, Tool: name}
	}
	if vendor != d.Engine {
		return "", "", &Problem{Code: ToolOfOther, Tool: name, Found: string(vendor)}
	}
	needed := fmt.Sprintf("%d.%d", server.Major, server.Minor)
	// A release of PostgreSQL is one number, and the second one counts only corrections.
	older := major < server.Major || d.Engine != sqlengine.PostgreSQL && major == server.Major && minor < server.Minor
	if older {
		return "", "", &Problem{Code: ToolTooOld, Tool: name, Found: fmt.Sprintf("%d.%d", major, minor), Needed: needed}
	}
	return path, version, nil
}

// The first line of --version of the tools:
//
//	pg_dump (PostgreSQL) 18.6 (Debian 18.6-1.pgdg12+2)
//	mysqldump  Ver 8.4.13 for Linux on x86_64 (MySQL Community Server - GPL)
//	/usr/bin/mysql  Ver 8.4.13 for Linux on x86_64 (MySQL Community Server - GPL)
//	mariadb-dump from 12.3.4-MariaDB, client 10.20 for debian-linux-gnu (x86_64)
//	mysqldump  Ver 10.19 Distrib 10.11.19-MariaDB, for debian-linux-gnu (x86_64)
var (
	postgresVersion = regexp.MustCompile(`^pg_\w+ \([^)]+\) (\d+)(?:\.(\d+))?`)
	mariadbVersion  = regexp.MustCompile(`(\d+)\.(\d+)\.\d+-MariaDB`)
	mysqlVersion    = regexp.MustCompile(`^(?:\S*/)?mysql\w*\s+Ver (\d+)\.(\d+)\.\d+`)
)

func toolVersion(text string) (vendor sqlengine.Engine, major, minor int, known bool) {
	// MariaDB comes before MySQL, because its tools can have the names of MySQL's.
	for _, one := range []struct {
		vendor  sqlengine.Engine
		pattern *regexp.Regexp
	}{{sqlengine.PostgreSQL, postgresVersion}, {sqlengine.MariaDB, mariadbVersion}, {sqlengine.MySQL, mysqlVersion}} {
		if found := one.pattern.FindStringSubmatch(text); found != nil {
			major, _ = strconv.Atoi(found[1])
			minor, _ = strconv.Atoi(found[2]) // 0 for a beta of PostgreSQL, which has none
			return one.vendor, major, minor, true
		}
	}
	return "", 0, 0, false
}
