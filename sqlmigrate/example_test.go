package sqlmigrate_test

import (
	"fmt"

	"github.com/RCooLeR/kit/sqlmigrate"
)

func ExampleMigration() {
	fmt.Println(sqlmigrate.Migration{Version: 1, Name: "foundation"})
	// Output: 000001_foundation
}
