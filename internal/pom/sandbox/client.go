package sandbox

import (
	"errors"
	"os"
	"strings"
	"time"
)

const (
	// ClientCommand is the internal subcommand of PiM that runs inside the client
	// container. It must call LimitClient before anything else.
	ClientCommand = "pom-client"

	clientProgram = "/pim"
	limitFlag     = "--limit="
	deadlineExit  = 124
)

// LimitClient makes this process exit when its time is over, even if the PiM
// that started it no longer exists. args are the arguments after ClientCommand;
// the ones meant for the client are returned. On error the client must exit.
func LimitClient(args []string) ([]string, error) {
	if len(args) == 0 {
		return nil, errors.New("the client has no time limit")
	}
	value, ok := strings.CutPrefix(args[0], limitFlag)
	limit, err := time.ParseDuration(value)
	if !ok || err != nil || limit <= 0 || limit > MaxRunTime {
		return nil, errors.New("the client has no valid time limit")
	}
	time.AfterFunc(limit, func() { os.Exit(deadlineExit) })
	return args[1:], nil
}
