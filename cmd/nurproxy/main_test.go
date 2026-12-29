package main

import (
	"os"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"golang.org/x/crypto/bcrypt"
)

// TestMain hashes admin passwords at the minimum bcrypt cost so the CLI
// tests that run the setup flow stay fast. Started as a help child (see
// runHelpChild), it runs main() with the given arguments instead.
func TestMain(m *testing.M) {
	if os.Getenv(helpChildEnv) == "1" {
		os.Args = append([]string{"nurproxy"}, strings.Split(os.Getenv(helpChildArgs), "\x1f")...)
		main()
		os.Exit(0)
	}
	auth.SetHashCostForTesting(bcrypt.MinCost)
	os.Exit(m.Run())
}
