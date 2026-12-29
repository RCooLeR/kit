package sqlengine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Server describes the database server behind a connection.
type Server struct {
	Engine       Engine
	Major, Minor int
	// Version is the server's own version text.
	Version string
}

// AtLeast reports whether the server is release major.minor or newer.
func (s Server) AtLeast(major, minor int) bool {
	return s.Major > major || (s.Major == major && s.Minor >= minor)
}

// RowQueryer is the part of *sql.DB, *sql.Conn and *sql.Tx that Detect needs.
type RowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Detect asks the server which engine and release it is.
func Detect(ctx context.Context, db RowQueryer) (Server, error) {
	var version string
	if err := db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		return Server{}, fmt.Errorf("read database server version: %w", err)
	}
	return parseVersion(version)
}

func parseVersion(version string) (Server, error) {
	server := Server{Engine: MySQL, Version: version}
	// MariaDB can put this prefix in front of its version for old replication clients.
	release := strings.TrimPrefix(version, "5.5.5-")
	if rest, found := strings.CutPrefix(version, "PostgreSQL "); found {
		server.Engine, release = PostgreSQL, rest
	} else if strings.Contains(strings.ToLower(version), "mariadb") {
		server.Engine = MariaDB
	}
	major, rest := leadingNumber(release)
	if major < 0 {
		return Server{}, errors.New("unrecognized database server version")
	}
	server.Major = major
	// A PostgreSQL beta has no minor number: "19beta1".
	if after, found := strings.CutPrefix(rest, "."); found {
		if minor, _ := leadingNumber(after); minor >= 0 {
			server.Minor = minor
		}
	}
	return server, nil
}

// leadingNumber splits off the digits text starts with. The number is -1 when there are none.
func leadingNumber(text string) (int, string) {
	end := 0
	for end < len(text) && text[end] >= '0' && text[end] <= '9' {
		end++
	}
	number, err := strconv.Atoi(text[:end])
	if err != nil {
		return -1, text
	}
	return number, text[end:]
}
