//go:build unix

package backup

import (
	"os"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/RCooLeR/kit/backup/backuptest"
	"github.com/RCooLeR/kit/sqlengine"
)

// TestTLS checks the actual load tool's session against an opt-in test server with an untrusted certificate.
func TestTLS(t *testing.T) {
	engine := sqlengine.Engine(os.Getenv("KIT_TEST_ENGINE"))
	if !backuptest.Required() || engine == sqlengine.PostgreSQL {
		t.Skip("requires a MySQL or MariaDB test server and its client")
	}
	config, err := mysql.ParseDSN(os.Getenv("KIT_TEST_DSN"))
	if !engine.MySQLFamily() || err != nil || !strings.HasSuffix(config.DBName, "_test") {
		t.Fatal("KIT_TEST_DSN must name a test database")
	}
	cipher := func(mode string) (string, error) {
		config.TLSConfig = mode
		c, err := mysqlConnection(engine, config.FormatDSN())
		if err != nil {
			t.Fatal(err)
		}
		name := loadTool(engine)
		run := invocation{path: name, name: name, connection: c, arguments: []string{"--defaults-file=" + inheritedSecret, "--batch", "--skip-column-names", "--execute=SHOW SESSION STATUS LIKE 'Ssl_cipher'"}}
		var output strings.Builder
		err = run.run(t.Context(), nil, &output)
		_, value, _ := strings.Cut(strings.TrimSpace(output.String()), "\t")
		return value, err
	}
	if found, err := cipher("false"); err != nil || found != "" {
		t.Errorf("without TLS the connection has %q, %v", found, err)
	}
	for _, mode := range []string{"skip-verify", "preferred"} {
		if found, err := cipher(mode); err != nil || found == "" {
			t.Errorf("with tls=%s the connection has %q, %v", mode, found, err)
		}
	}
	if _, err := cipher("true"); err == nil {
		t.Error("the tool for loading accepts any certificate")
	}
}
