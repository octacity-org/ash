package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"ash/internal/service"
	"ash/internal/shell"
)

func runShell(ctx context.Context, args []string, s *service.ShellService, in io.Reader, out, errout io.Writer) error {
	if len(args) < 2 {
		return fmt.Errorf("shell requires create|list|send|run|read|wait|close HOST")
	}
	operation, name := args[0], args[1]
	switch operation {
	case "create":
		opts, err := parseShellCreate(args[2:])
		if err != nil {
			return err
		}
		info, err := s.Create(ctx, name, opts)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(info)
	case "list":
		if len(args) != 2 {
			return fmt.Errorf("shell list requires HOST")
		}
		shells, err := s.List(ctx, name)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(shells)
	case "send":
		if len(args) < 3 {
			return fmt.Errorf("shell send requires HOST ID [INPUT]")
		}
		var input string
		switch {
		case len(args) == 3:
			data, err := readInput(ctx, in, shell.MaxInputSize)
			if err != nil {
				return err
			}
			input = string(data)
		case len(args) == 4:
			input = args[3]
		case len(args) == 5 && args[3] == "--":
			input = args[4]
		default:
			return fmt.Errorf("shell send requires HOST ID [INPUT]; omit INPUT to read stdin")
		}
		return s.Send(ctx, name, args[2], input)
	case "read":
		if len(args) < 3 {
			return fmt.Errorf("shell read requires HOST ID [--cursor VALUE] [--json]")
		}
		cursor := ""
		asJSON := false
		for i := 3; i < len(args); i++ {
			switch {
			case args[i] == "--json":
				asJSON = true
			case args[i] == "--cursor":
				i++
				if i == len(args) {
					return fmt.Errorf("--cursor requires a value")
				}
				cursor = args[i]
			case strings.HasPrefix(args[i], "--cursor="):
				cursor = strings.TrimPrefix(args[i], "--cursor=")
			default:
				return fmt.Errorf("unknown shell read option %q", args[i])
			}
		}
		output, err := s.Read(ctx, name, args[2], cursor)
		if err != nil {
			return err
		}
		if asJSON {
			return json.NewEncoder(out).Encode(output)
		}
		if _, err = io.WriteString(out, output.Content); err != nil {
			return err
		}
		if output.Truncated {
			_, err = fmt.Fprintln(errout, "ash: shell output truncated")
		}
		return err
	case "wait":
		return runShellWait(ctx, s, args, name, out)
	case "run":
		return runShellRun(ctx, s, args, name, in, out)
	case "close":
		if len(args) != 3 {
			return fmt.Errorf("shell close requires HOST ID")
		}
		return s.Close(ctx, name, args[2])
	default:
		return fmt.Errorf("unknown shell operation %q", operation)
	}
}

func parseShellCreate(args []string) (shell.CreateOptions, error) {
	var opts shell.CreateOptions
	for i := 0; i < len(args); i++ {
		flag, value, inline := strings.Cut(args[i], "=")
		if !inline {
			if i+1 == len(args) {
				return opts, fmt.Errorf("shell create requires HOST [--cwd PATH] [--name NAME] [--idle-timeout DURATION]")
			}
			i++
			value = args[i]
		}
		switch flag {
		case "--cwd":
			opts.Cwd = value
		case "--name":
			opts.Name = value
		case "--idle-timeout":
			timeout, err := time.ParseDuration(value)
			if err != nil {
				return opts, fmt.Errorf("--idle-timeout: %w", err)
			}
			opts.IdleTimeout = &timeout
		default:
			return opts, fmt.Errorf("unknown shell create option %q", flag)
		}
	}
	return opts, nil
}

// shellExit carries the exit status of a command run in a shell.
type shellExit struct{ code int }

func (e shellExit) Error() string { return fmt.Sprintf("command exited with status %d", e.code) }

func runShellRun(ctx context.Context, s *service.ShellService, args []string, name string, in io.Reader, out io.Writer) error {
	if len(args) < 3 {
		return fmt.Errorf("shell run requires HOST ID [--timeout DURATION] [--json] [--] [COMMAND]")
	}
	var timeout time.Duration
	asJSON := false
	command, hasCommand := "", false
	for i := 3; i < len(args); i++ {
		arg := args[i]
		var err error
		switch {
		case arg == "--json":
			asJSON = true
		case arg == "--timeout":
			if i++; i == len(args) {
				return fmt.Errorf("--timeout requires a value")
			}
			timeout, err = time.ParseDuration(args[i])
		case strings.HasPrefix(arg, "--timeout="):
			timeout, err = time.ParseDuration(strings.TrimPrefix(arg, "--timeout="))
		case arg == "--" && i+2 == len(args):
			command, hasCommand = args[i+1], true
			i++
		case !strings.HasPrefix(arg, "--") && i+1 == len(args):
			command, hasCommand = arg, true
		default:
			return fmt.Errorf("unknown shell run option %q", arg)
		}
		if err != nil {
			return err
		}
	}
	if !hasCommand {
		data, err := readInput(ctx, in, shell.MaxInputSize)
		if err != nil {
			return err
		}
		command = string(data)
	}
	result, err := s.Run(ctx, name, args[2], command, timeout)
	if err != nil {
		return err
	}
	if asJSON {
		if err = json.NewEncoder(out).Encode(result); err != nil {
			return err
		}
	} else if _, err = io.WriteString(out, result.Output); err != nil {
		return err
	}
	if result.ExitCode == nil {
		reason := "the command is still running"
		if result.Truncated {
			reason = "the output reached the size limit before the command finished"
		}
		return fmt.Errorf("%s; wait for it with: ash shell wait %s %s --cursor %s --until %s", reason, name, args[2], result.Cursor, result.WaitUntil)
	}
	if *result.ExitCode != 0 {
		return shellExit{code: *result.ExitCode}
	}
	return nil
}

func runShellWait(ctx context.Context, s *service.ShellService, args []string, name string, out io.Writer) error {
	if len(args) < 3 {
		return fmt.Errorf("shell wait requires HOST ID [--cursor VALUE] [--until TEXT|--regex EXPR] [--timeout DURATION] [--json]")
	}
	req := shell.WaitRequest{Timeout: 30 * time.Second}
	asJSON := false
	need := func(i *int, flag string) (string, error) {
		*i = *i + 1
		if *i == len(args) {
			return "", fmt.Errorf("%s requires a value", flag)
		}
		return args[*i], nil
	}
	for i := 3; i < len(args); i++ {
		arg := args[i]
		var err error
		switch {
		case arg == "--json":
			asJSON = true
		case arg == "--cursor":
			req.Cursor, err = need(&i, "--cursor")
		case strings.HasPrefix(arg, "--cursor="):
			req.Cursor = strings.TrimPrefix(arg, "--cursor=")
		case arg == "--until":
			req.Literal, err = need(&i, "--until")
		case strings.HasPrefix(arg, "--until="):
			req.Literal = strings.TrimPrefix(arg, "--until=")
		case arg == "--regex":
			req.Regex, err = need(&i, "--regex")
		case strings.HasPrefix(arg, "--regex="):
			req.Regex = strings.TrimPrefix(arg, "--regex=")
		case arg == "--timeout":
			var value string
			if value, err = need(&i, "--timeout"); err == nil {
				req.Timeout, err = time.ParseDuration(value)
			}
		case strings.HasPrefix(arg, "--timeout="):
			req.Timeout, err = time.ParseDuration(strings.TrimPrefix(arg, "--timeout="))
		default:
			return fmt.Errorf("unknown shell wait option %q", arg)
		}
		if err != nil {
			return err
		}
	}
	result, err := s.Wait(ctx, name, args[2], req)
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(out).Encode(result)
	}
	_, err = io.WriteString(out, result.Content)
	return err
}

// readInput bounds input and interrupts a pipe read when the process is canceled.
func readInput(ctx context.Context, in io.Reader, limit int) ([]byte, error) {
	stop := func() bool { return true }
	if closer, ok := in.(io.Closer); ok {
		stop = context.AfterFunc(ctx, func() { closer.Close() })
	}
	data, err := io.ReadAll(io.LimitReader(in, int64(limit)+1))
	stop()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("input exceeds %d byte limit", limit)
	}
	return data, nil
}
