package sandbox

import (
	"fmt"
	"os"
	"testing"
	"time"
)

const (
	fakeVar   = "PIM_POM_TEST_FAKE"
	clientVar = "PIM_POM_TEST_LIMIT_CLIENT"
)

// The test binary also plays the other processes that the tests need: another
// PiM, the Docker CLI and the client.
func TestMain(m *testing.M) {
	var err error
	switch {
	case os.Getenv(helperVar) != "":
		err = helperMain(os.Getenv(helperVar))
	case os.Getenv(fakeVar) != "":
		err = fakeMain(os.Getenv(fakeVar), os.Args[1:])
	case os.Getenv(clientVar) != "":
		if _, err = LimitClient([]string{os.Getenv(clientVar)}); err == nil {
			time.Sleep(time.Minute)
		}
	default:
		os.Exit(m.Run())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
