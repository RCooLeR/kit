package sqlmigrate

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/RCooLeR/kit/sqlengine"
)

type direction string

const (
	up   direction = "up"
	down direction = "down"
)

// migration is one version with its parsed files.
type migration struct {
	Migration
	up, down []statement
	hasDown  bool
}

func (m migration) statements(d direction) []statement {
	if d == down {
		return m.down
	}
	return m.up
}

// statement is one SQL statement of a file.
type statement struct {
	text string
	// table is the table a schema change alters, on the MySQL family. It is empty for a data
	// statement, and always on PostgreSQL, where both kinds run in a transaction.
	table string
}

func (s statement) checksum() string { return checksum([]statement{s}) }

// checksum identifies a list of statements.
func checksum(statements []statement) string {
	hash := sha256.New()
	for _, s := range statements {
		// The length keeps two statements apart from one that contains both.
		_ = binary.Write(hash, binary.BigEndian, uint64(len(s.text))) // a hash never fails
		hash.Write([]byte(s.text))
	}
	return hex.EncodeToString(hash.Sum(nil))
}

var fileName = regexp.MustCompile(`^([0-9]{1,18})_([a-z0-9_]{1,200})\.(up|down)\.sql$`)

// loadMigrations reads every .sql file at the root of files, ordered by version.
func loadMigrations(engine sqlengine.Engine, files fs.FS) ([]migration, error) {
	if files == nil {
		return nil, errors.New("no migration files given")
	}
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, fmt.Errorf("list migrations: %w", err)
	}
	byVersion := make(map[int64]*migration)
	hasUp := make(map[int64]bool)
	for _, file := range entries {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".sql") {
			continue
		}
		parts := fileName.FindStringSubmatch(file.Name())
		if parts == nil {
			return nil, fmt.Errorf("migration file %s: the name must look like 000001_create_accounts.up.sql", file.Name())
		}
		version, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || version == 0 {
			return nil, fmt.Errorf("migration file %s: versions start at 1", file.Name())
		}
		m := byVersion[version]
		if m == nil {
			m = &migration{Migration: Migration{Version: version, Name: parts[2]}}
			byVersion[version] = m
		}
		isUp := direction(parts[3]) == up
		if m.Name != parts[2] || (isUp && hasUp[version]) || (!isUp && m.hasDown) {
			return nil, fmt.Errorf("migration file %s: version %d is used twice", file.Name(), version)
		}
		statements, err := readStatements(engine, files, file.Name())
		if err != nil {
			return nil, fmt.Errorf("migration file %s: %w", file.Name(), err)
		}
		if isUp {
			m.up, hasUp[version] = statements, true
		} else {
			m.down, m.hasDown = statements, true
		}
	}
	if len(byVersion) == 0 {
		return nil, errors.New("no migration files found")
	}
	migrations := make([]migration, 0, len(byVersion))
	for version, m := range byVersion {
		if !hasUp[version] || len(m.up) == 0 {
			return nil, fmt.Errorf("migration %s has no up statements", m)
		}
		migrations = append(migrations, *m)
	}
	slices.SortFunc(migrations, func(a, b migration) int { return cmp.Compare(a.Version, b.Version) })
	return migrations, nil
}

func readStatements(engine sqlengine.Engine, files fs.FS, name string) ([]statement, error) {
	content, err := fs.ReadFile(files, name)
	if err != nil {
		return nil, err
	}
	// A checkout with other line endings must not look like a changed file.
	texts, err := engine.SplitStatements(strings.ReplaceAll(string(content), "\r\n", "\n"))
	if err != nil {
		return nil, err
	}
	statements := make([]statement, 0, len(texts))
	for i, text := range texts {
		s := statement{text: text}
		if engine.MySQLFamily() {
			s.table, err = changedTable(text)
		} else {
			err = refuseTransactionControl(text)
		}
		if err != nil {
			return nil, fmt.Errorf("statement %d: %w", i+1, err)
		}
		statements = append(statements, s)
	}
	return statements, nil
}

// refuseTransactionControl keeps a PostgreSQL file from ending the transaction it runs in.
func refuseTransactionControl(text string) error {
	h := newHead(text)
	for _, word := range []string{"BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "PREPARE"} {
		if h.accept(word) {
			return fmt.Errorf("%s is not allowed: every migration already runs in one transaction", word)
		}
	}
	return nil
}

var errUnsupported = errors.New("only data statements and CREATE, ALTER, DROP, RENAME or TRUNCATE " +
	"of one table or its index can be resumed after an interruption")

// changedTable returns the table that a MySQL-family schema change alters, or "" for a data
// statement. Statements whose effect an interrupted run could not recognise are refused: those
// that change several tables, other objects or only the session.
func changedTable(text string) (string, error) {
	h := newHead(text)
	var table string
	switch {
	case h.accept("INSERT"), h.accept("UPDATE"), h.accept("DELETE"), h.accept("REPLACE"), h.accept("WITH"):
		return "", nil
	case h.accept("CREATE", "TABLE"):
		h.accept("IF", "NOT", "EXISTS")
		table = h.name()
	case h.accept("CREATE", "INDEX"), h.accept("CREATE", "UNIQUE", "INDEX"), h.accept("CREATE", "FULLTEXT", "INDEX"):
		h.accept("IF", "NOT", "EXISTS")
		table = h.indexTable()
	case h.accept("ALTER", "TABLE"):
		h.accept("IF", "EXISTS")
		table = h.name()
	case h.accept("DROP", "TABLE"):
		h.accept("IF", "EXISTS")
		table = h.name()
	case h.accept("DROP", "INDEX"):
		h.accept("IF", "EXISTS")
		table = h.indexTable()
	case h.accept("RENAME", "TABLE"):
		table = h.name()
		if !h.accept("TO") || h.name() == "" {
			return "", errUnsupported
		}
	case h.accept("TRUNCATE"):
		h.accept("TABLE")
		table = h.name()
	}
	// A comma means a list of tables, a dot a table of another database.
	if table == "" || h.accept(",") || h.accept(".") {
		return "", errUnsupported
	}
	return table, nil
}

// head walks over the first words of a statement.
type head struct{ words []string }

var headWord = regexp.MustCompile("^\\s*(`[^`]+`|[A-Za-z0-9_$]+|[^\\sA-Za-z0-9_$])")

func newHead(text string) *head {
	h := new(head)
	for len(h.words) < 12 {
		found := headWord.FindStringSubmatch(text)
		if found == nil {
			break
		}
		h.words = append(h.words, found[1])
		text = text[len(found[0]):]
	}
	return h
}

// accept consumes the given words if they come next.
func (h *head) accept(words ...string) bool {
	if len(h.words) < len(words) {
		return false
	}
	for i, word := range words {
		if !strings.EqualFold(h.words[i], word) {
			return false
		}
	}
	h.words = h.words[len(words):]
	return true
}

// name consumes an identifier and returns it without quotes, or "" when none comes next.
func (h *head) name() string {
	if len(h.words) == 0 {
		return ""
	}
	word := h.words[0]
	name := strings.Trim(word, "`")
	if name == word && !regularName.MatchString(word) {
		return ""
	}
	h.words = h.words[1:]
	return name
}

var regularName = regexp.MustCompile(`^[A-Za-z0-9_$]+$`)

// indexTable consumes `index_name [USING type] ON table`.
func (h *head) indexTable() string {
	if h.name() == "" {
		return ""
	}
	if h.accept("USING") {
		h.name()
	}
	if !h.accept("ON") {
		return ""
	}
	return h.name()
}
