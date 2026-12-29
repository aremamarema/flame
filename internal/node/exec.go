package node

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// runFunc executes a command and returns its combined stdout/stderr output.
// stdin, when non-empty, is piped to the command.
type runFunc func(ctx context.Context, stdin, name string, args ...string) (string, error)

func execRun(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := strings.TrimSpace(buf.String())
	if err != nil {
		if out != "" {
			return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, out)
		}
		return out, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return out, nil
}
