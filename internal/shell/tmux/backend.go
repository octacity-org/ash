// Package tmux controls named, detached tmux sessions over short SSH calls.
//
// tmux is isolated behind the -L ash server socket so ASH only ever lists and
// controls its own ash-<id> sessions, never the user's personal sessions.
package tmux

import (
	"ash/internal/host"
	"ash/internal/shell"
	"ash/internal/transport"
	sshtransport "ash/internal/transport/ssh"
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Backend struct{ transport transport.Transport }

func New(t transport.Transport) *Backend { return &Backend{transport: t} }
func (*Backend) Name() string            { return "tmux" }

// prelude resolves tmux and fails with a backend-unavailable error when absent.
const prelude = `unset TMUX
tmux_bin=$(command -v tmux) || { printf 'tmux is required for the tmux shell backend\n' >&2; exit 127; }
`
const tmux = `"$tmux_bin" -L ash `

func (b *Backend) run(ctx context.Context, h host.Host, command, cwd string) (transport.ExecResult, error) {
	result, err := b.transport.Exec(ctx, h, transport.ExecRequest{Command: prelude + command, Cwd: cwd, Timeout: 30 * time.Second})
	if err != nil {
		return result, err
	}
	if result.ExitCode == 127 {
		return result, fmt.Errorf("%w: tmux is required for the tmux shell backend", shell.ErrUnavailable)
	}
	if result.ExitCode != 0 {
		return result, &commandError{code: result.ExitCode, message: strings.TrimSpace(result.Stderr)}
	}
	return result, nil
}

func sessionName(id string) string { return "ash-" + id }

// touch records that ASH used the shell, in the @ash_used session option read
// by Statuses. It runs in the same remote command as the operation.
func touch(id string) string {
	return tmux + "set-option -t " + sshtransport.QuoteShell(sessionName(id)) + ` @ash_used "$(date +%s)" 2>/dev/null` + "\n"
}

// statusScript prints the remote time, then one line per ASH-owned session:
// name, @ash_name, @ash_idle, @ash_used, last output time and whether the
// pane's shell has a child process. A session without @ash_used, such as one
// created by an older ASH, starts its idle clock now. Without pgrep a session
// counts as busy, so it is never expired by mistake.
const statusScript = `ash_now=$(date +%s)
ash_list=$(` + tmux + `list-sessions -F '#{session_name}|#{@ash_name}|#{@ash_idle}|#{@ash_used}|#{window_activity}|#{pane_pid}') || exit
printf 'now|%s\n' "$ash_now"
printf '%s\n' "$ash_list" | while IFS='|' read -r ash_n ash_name ash_idle ash_used ash_act ash_pid; do
	case $ash_n in ash-sh_*) ;; *) continue ;; esac
	if [ -z "$ash_used" ]; then
		ash_used=$ash_now
		` + tmux + `set-option -t "$ash_n" @ash_used "$ash_used" 2>/dev/null
	fi
	ash_busy=1
	if command -v pgrep >/dev/null 2>&1 && ! pgrep -P "$ash_pid" >/dev/null 2>&1; then ash_busy=0; fi
	printf 'shell|%s|%s|%s|%s|%s|%s\n' "$ash_n" "$ash_name" "$ash_idle" "$ash_used" "$ash_act" "$ash_busy"
done
`

// Statuses returns live ASH-owned sessions with their recorded name and
// timeout, idle time and whether a command is running.
func (b *Backend) Statuses(ctx context.Context, h host.Host) ([]shell.Status, error) {
	r, err := b.run(ctx, h, statusScript, "")
	if err != nil {
		var commandErr *commandError
		if errors.As(err, &commandErr) && r.ExitCode == 1 && noServer(r.Stderr+r.Stdout) {
			return []shell.Status{}, nil
		}
		return nil, err
	}
	if r.StdoutTruncated {
		return nil, fmt.Errorf("tmux session list exceeds output limit")
	}
	return parseStatuses(r.Stdout)
}

func parseStatuses(out string) ([]shell.Status, error) {
	var now int64
	statuses := []shell.Status{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(line, "|")
		switch {
		case len(fields) == 2 && fields[0] == "now":
			n, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("parse remote time: %w", err)
			}
			now = n
		case len(fields) == 7 && fields[0] == "shell":
			id := strings.TrimPrefix(fields[1], "ash-")
			if shell.ValidateID(id) != nil {
				continue
			}
			st := shell.Status{ID: id, Busy: fields[6] != "0"}
			if shell.ValidateName(fields[2]) == nil {
				st.Name = fields[2]
			}
			if secs, err := strconv.ParseInt(fields[3], 10, 64); err == nil && secs >= 0 {
				timeout := time.Duration(secs) * time.Second
				st.IdleTimeout = &timeout
			}
			// The shell was last active at the later of ASH use and output.
			var last int64
			for _, field := range fields[4:6] {
				if t, err := strconv.ParseInt(field, 10, 64); err == nil && t > last {
					last = t
				}
			}
			if last > 0 && now > last {
				st.Idle = time.Duration(now-last) * time.Second
			}
			statuses = append(statuses, st)
		}
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].ID < statuses[j].ID })
	return statuses, nil
}

// List returns live ASH-owned tmux sessions, tolerant of a missing server.
func (b *Backend) List(ctx context.Context, h host.Host) ([]string, error) {
	r, err := b.run(ctx, h, tmux+`list-sessions -F '#{session_name}'`, "")
	if err != nil {
		var commandErr *commandError
		if errors.As(err, &commandErr) && r.ExitCode == 1 && noServer(r.Stderr+r.Stdout) {
			return []string{}, nil
		}
		return nil, err
	}
	if r.StdoutTruncated {
		return nil, fmt.Errorf("tmux session list exceeds output limit")
	}
	ids := []string{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		name := strings.TrimSpace(line)
		if !strings.HasPrefix(name, "ash-") {
			continue
		}
		id := strings.TrimPrefix(name, "ash-")
		if shell.ValidateID(id) == nil {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func noServer(message string) bool {
	lower := strings.ToLower(message)
	return strings.Contains(lower, "no server running") || strings.Contains(lower, "no sessions") || strings.Contains(lower, "error connecting to")
}

func (b *Backend) live(ctx context.Context, h host.Host, id string) error {
	if err := shell.ValidateID(id); err != nil {
		return err
	}
	ids, err := b.List(ctx, h)
	if err != nil {
		return err
	}
	for _, found := range ids {
		if found == id {
			return nil
		}
	}
	return shell.ErrNotFound
}

func (b *Backend) Create(ctx context.Context, h host.Host, id string, opts shell.CreateOptions) error {
	if err := shell.ValidateID(id); err != nil {
		return err
	}
	ids, err := b.List(ctx, h)
	if err != nil {
		return err
	}
	for _, found := range ids {
		if found == id {
			return fmt.Errorf("shell already exists")
		}
	}
	session := sshtransport.QuoteShell(sessionName(id))
	command := tmux + "new-session -d -s " + session + " -x 200 -y 50"
	if opts.Cwd != "" {
		command += " -c " + expandCwd(opts.Cwd)
	}
	// One tmux call creates the session and records its options.
	command += ` \; set-option -t ` + session + ` @ash_used "$(date +%s)"`
	if opts.Name != "" {
		if err := shell.ValidateName(opts.Name); err != nil {
			return err
		}
		command += ` \; set-option -t ` + session + ` @ash_name ` + sshtransport.QuoteShell(opts.Name)
	}
	if opts.IdleTimeout != nil {
		command += ` \; set-option -t ` + session + ` @ash_idle ` + strconv.FormatInt(int64(*opts.IdleTimeout/time.Second), 10)
	}
	if _, err := b.run(ctx, h, command, ""); err != nil {
		return err
	}
	return b.live(ctx, h, id)
}

func (b *Backend) Send(ctx context.Context, h host.Host, id, input string) error {
	if err := shell.ValidateID(id); err != nil {
		return err
	}
	if len(input) > shell.MaxInputSize {
		return fmt.Errorf("shell input exceeds %d bytes", shell.MaxInputSize)
	}
	if strings.ContainsRune(input, 0) {
		return fmt.Errorf("shell input cannot contain NUL")
	}
	if err := b.live(ctx, h, id); err != nil {
		return err
	}
	_, err := b.run(ctx, h, touch(id)+tmux+"send-keys -t "+sshtransport.QuoteShell(sessionName(id))+" -l -- "+sshtransport.QuoteShell(input), "")
	return err
}

func (b *Backend) Read(ctx context.Context, h host.Host, id string, req shell.ReadRequest) (shell.Output, error) {
	if err := b.live(ctx, h, id); err != nil {
		return shell.Output{}, err
	}
	r, err := b.run(ctx, h, touch(id)+tmux+"capture-pane -p -t "+sshtransport.QuoteShell(sessionName(id))+" -S -", "")
	if err != nil {
		return shell.Output{}, err
	}
	pane := sessionName(id)
	output := shell.Output{Truncated: r.StdoutTruncated}
	if req.Cursor == "" {
		output.Content = r.Stdout
	} else if cursor, decodeErr := shell.DecodeCursor(req.Cursor); decodeErr != nil {
		output.Content = r.Stdout
		output.Resync = true
	} else if suffix, ok := shell.Apply(cursor, id, pane, []byte(r.Stdout)); ok {
		output.Content = string(suffix)
	} else {
		output.Content = r.Stdout
		output.Resync = true
	}
	cursor, err := shell.EncodeCursor(id, pane, []byte(r.Stdout))
	if err != nil {
		return shell.Output{}, err
	}
	output.Cursor = cursor
	return output, nil
}

func (b *Backend) Close(ctx context.Context, h host.Host, id string) error {
	if err := shell.ValidateID(id); err != nil {
		return err
	}
	// Query real state first; never trust local metadata. A missing server means
	// there is nothing to close.
	if _, err := b.List(ctx, h); err != nil {
		return err
	}
	r, err := b.run(ctx, h, tmux+"kill-session -t "+sshtransport.QuoteShell(sessionName(id)), "")
	if err != nil {
		var commandErr *commandError
		if !errors.As(err, &commandErr) || !sessionGone(r.Stderr+r.Stdout) {
			return err
		}
	}
	return nil
}

func sessionGone(message string) bool {
	lower := strings.ToLower(message)
	return strings.Contains(lower, "can't find session") || strings.Contains(lower, "session not found") || strings.Contains(lower, "no server running")
}

// expandCwd supports ~ by expanding it in the remote shell, matching exec.
func expandCwd(cwd string) string {
	switch {
	case cwd == "~":
		return `"$HOME"`
	case strings.HasPrefix(cwd, "~/"):
		return `"$HOME"/` + sshtransport.QuoteShell(cwd[2:])
	default:
		return sshtransport.QuoteShell(cwd)
	}
}

type commandError struct {
	code    int
	message string
}

func (e *commandError) Error() string {
	return fmt.Sprintf("tmux command failed (exit %d): %s", e.code, e.message)
}
