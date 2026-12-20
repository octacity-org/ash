// Package zellij controls named, detached Zellij sessions over short SSH calls.
package zellij

import (
	"ash/internal/host"
	"ash/internal/shell"
	"ash/internal/transport"
	sshtransport "ash/internal/transport/ssh"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Backend struct{ transport transport.Transport }

func New(t transport.Transport) *Backend { return &Backend{transport: t} }
func (*Backend) Name() string            { return "zellij" }

// Resolve the ordinary PATH first, then Cargo's conventional installation path.
// Every invocation verifies the backend version and ignores personal config.
const prelude = `unset ZELLIJ ZELLIJ_SESSION_NAME
zellij_bin=$(command -v zellij) || zellij_bin="$HOME/.cargo/bin/zellij"
[ -x "$zellij_bin" ] || { printf 'Zellij 0.44 or newer is required\n' >&2; exit 127; }
version=$("$zellij_bin" --version) || exit 127
version=${version#zellij }
major=${version%%.*}
rest=${version#*.}
minor=${rest%%.*}
case "$major:$minor" in *[!0-9:]*|:*|*:) exit 127;; esac
if [ "$major" -eq 0 ] && [ "$minor" -lt 44 ]; then printf 'Zellij 0.44 or newer is required\n' >&2; exit 127; fi
`
const zellij = `"$zellij_bin" --config /dev/null `

func (b *Backend) run(ctx context.Context, h host.Host, command, cwd string) (transport.ExecResult, error) {
	result, err := b.transport.Exec(ctx, h, transport.ExecRequest{Command: prelude + command, Cwd: cwd, Timeout: 30 * time.Second})
	if err != nil {
		return result, err
	}
	if result.ExitCode == 127 {
		return result, fmt.Errorf("%w: Zellij 0.44 or newer is required", shell.ErrUnavailable)
	}
	if result.ExitCode != 0 {
		return result, &commandError{code: result.ExitCode, message: strings.TrimSpace(result.Stderr)}
	}
	return result, nil
}
func (b *Backend) List(ctx context.Context, h host.Host) ([]string, error) {
	r, err := b.run(ctx, h, zellij+"list-sessions --no-formatting", "")
	if err != nil {
		var commandErr *commandError
		if errors.As(err, &commandErr) && r.ExitCode == 1 && strings.Contains(r.Stderr+r.Stdout, "No active zellij sessions found") {
			return []string{}, nil
		}
		return nil, err
	}
	if r.StdoutTruncated {
		return nil, fmt.Errorf("zellij session list exceeds output limit")
	}
	ids := []string{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.Contains(line, "(EXITED") {
			continue
		}
		name := fields[0]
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
	if opts.Name != "" {
		if err := shell.ValidateName(opts.Name); err != nil {
			return err
		}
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
	// Keep the per-session config while the daemon runs: it reloads this path.
	// The deterministic remote path requires no local session metadata.
	command := `umask 077
ash_dir="$HOME/.cache/ash/shells/` + id + `"
mkdir -p -- "$HOME/.cache/ash/shells" || exit 1
mkdir -- "$ash_dir" || exit 1
ash_started=0
trap 'if [ "$ash_started" = 0 ]; then rm -f -- "$ash_dir/config.kdl" "$ash_dir/name" "$ash_dir/idle" "$ash_dir/used"; rmdir -- "$ash_dir"; fi' EXIT HUP INT TERM
printf '%s' ` + sshtransport.QuoteShell("load_plugins {}\nshow_startup_tips false\nshow_release_notes false\nsession_serialization false\nweb_server false\nweb_sharing \"disabled\"\n") + ` > "$ash_dir/config.kdl" || exit 1
` + meta(opts) + `"$zellij_bin" --config "$ash_dir/config.kdl" --layout-string 'layout { pane; }' attach --create-background ` + sshtransport.QuoteShell("ash-"+id) + " || exit 1\nash_started=1\n" + touch(id)
	if _, err = b.run(ctx, h, command, opts.Cwd); err != nil {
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
	pane, err := b.terminal(ctx, h, id)
	if err != nil {
		return err
	}
	_, err = b.run(ctx, h, touch(id)+sessionCommand(id)+"--session "+sshtransport.QuoteShell("ash-"+id)+" action write-chars --pane-id "+pane+" -- "+sshtransport.QuoteShell(input), "")
	return err
}
func (b *Backend) Read(ctx context.Context, h host.Host, id string, req shell.ReadRequest) (shell.Output, error) {
	pane, err := b.terminal(ctx, h, id)
	if err != nil {
		return shell.Output{}, err
	}
	r, err := b.run(ctx, h, touch(id)+sessionCommand(id)+"--session "+sshtransport.QuoteShell("ash-"+id)+" action dump-screen --full --pane-id "+pane, "")
	if err != nil {
		return shell.Output{}, err
	}
	output := shell.Output{Truncated: r.StdoutTruncated}
	if req.Cursor == "" {
		output.Content = r.Stdout
	} else if cursor, decodeErr := shell.DecodeCursor(req.Cursor); decodeErr != nil {
		// A malformed or expired cursor is not fatal: return a fresh snapshot.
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
	// Query real state even for an already-ended shell; never trust local metadata.
	if _, err := b.List(ctx, h); err != nil {
		return err
	}
	r, err := b.run(ctx, h, zellij+"delete-session --force "+sshtransport.QuoteShell("ash-"+id), "")
	if err != nil {
		var commandErr *commandError
		if !errors.As(err, &commandErr) || r.ExitCode != 2 || strings.TrimSpace(r.Stderr+r.Stdout) != `Session: "ash-`+id+`" not found.` {
			return err
		}
	}
	dir := `"$HOME/.cache/ash/shells/` + id + `/`
	_, err = b.run(ctx, h, `rm -f -- `+dir+`config.kdl" `+dir+`name" `+dir+`idle" `+dir+`used" && { [ ! -d "$HOME/.cache/ash/shells/`+id+`" ] || rmdir -- "$HOME/.cache/ash/shells/`+id+`"; }`, "")
	return err
}

type commandError struct {
	code    int
	message string
}

func (e *commandError) Error() string {
	return fmt.Sprintf("zellij command failed (exit %d): %s", e.code, e.message)
}

func (b *Backend) terminal(ctx context.Context, h host.Host, id string) (string, error) {
	if err := b.live(ctx, h, id); err != nil {
		return "", err
	}
	r, err := b.run(ctx, h, sessionCommand(id)+"--session "+sshtransport.QuoteShell("ash-"+id)+" action list-panes --json", "")
	if err != nil {
		return "", err
	}
	var panes []struct {
		ID       int  `json:"id"`
		IsPlugin bool `json:"is_plugin"`
		Exited   bool `json:"exited"`
	}
	if err = json.Unmarshal([]byte(r.Stdout), &panes); err != nil {
		return "", fmt.Errorf("parse zellij panes: %w", err)
	}
	found := ""
	for _, pane := range panes {
		if pane.IsPlugin || pane.Exited {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("ASH shell must have exactly one terminal pane")
		}
		if pane.ID < 0 {
			return "", fmt.Errorf("invalid zellij pane ID")
		}
		found = fmt.Sprintf("terminal_%d", pane.ID)
	}
	if found == "" {
		return "", shell.ErrNotFound
	}
	return found, nil
}

// meta writes the shell's last use, name and timeout into $ash_dir before the
// session starts, so a listing never sees the session without them. The last
// use is written again once the session has started, since starting Zellij
// can take seconds.
func meta(opts shell.CreateOptions) string {
	script := `date +%s > "$ash_dir/used" || exit 1` + "\n"
	if opts.Name != "" {
		script += `printf '%s' ` + sshtransport.QuoteShell(opts.Name) + ` > "$ash_dir/name" || exit 1` + "\n"
	}
	if opts.IdleTimeout != nil {
		script += `printf '%s' ` + strconv.FormatInt(int64(*opts.IdleTimeout/time.Second), 10) + ` > "$ash_dir/idle" || exit 1` + "\n"
	}
	return script
}

// touch records that ASH used the shell, in the used file read by Statuses. It
// runs in the same remote command as the operation.
func touch(id string) string {
	return `{ date +%s > "$HOME/.cache/ash/shells/` + id + `/used"; } 2>/dev/null` + "\n"
}

// Statuses returns live ASH-owned sessions with the name, timeout and last
// use recorded in each shell's directory. A shell without a used file, such
// as one created by an older ASH, starts its idle clock now. Zellij does not
// report output activity or running commands here, so idle time counts ASH
// use only and Busy is never set.
func (b *Backend) Statuses(ctx context.Context, h host.Host) ([]shell.Status, error) {
	ids, err := b.List(ctx, h)
	if err != nil || len(ids) == 0 {
		return []shell.Status{}, err
	}
	script := `ash_now=$(date +%s)
printf 'now|%s\n' "$ash_now"
for ash_id in ` + strings.Join(ids, " ") + `; do
	ash_dir="$HOME/.cache/ash/shells/$ash_id"
	[ -s "$ash_dir/used" ] || { printf '%s' "$ash_now" > "$ash_dir/used"; } 2>/dev/null
	printf 'shell|%s|%s|%s|%s\n' "$ash_id" "$(cat "$ash_dir/name" 2>/dev/null)" "$(cat "$ash_dir/idle" 2>/dev/null)" "$(cat "$ash_dir/used" 2>/dev/null)"
done
`
	r, err := b.run(ctx, h, script, "")
	if err != nil {
		return nil, err
	}
	var now int64
	statuses := []shell.Status{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "|")
		switch {
		case len(fields) == 2 && fields[0] == "now":
			if now, err = strconv.ParseInt(fields[1], 10, 64); err != nil {
				return nil, fmt.Errorf("parse remote time: %w", err)
			}
		case len(fields) == 5 && fields[0] == "shell" && shell.ValidateID(fields[1]) == nil:
			st := shell.Status{ID: fields[1]}
			if shell.ValidateName(fields[2]) == nil {
				st.Name = fields[2]
			}
			if secs, err := strconv.ParseInt(fields[3], 10, 64); err == nil && secs >= 0 {
				timeout := time.Duration(secs) * time.Second
				st.IdleTimeout = &timeout
			}
			if used, err := strconv.ParseInt(fields[4], 10, 64); err == nil && now > used {
				st.Idle = time.Duration(now-used) * time.Second
			}
			statuses = append(statuses, st)
		}
	}
	return statuses, nil
}

func sessionCommand(id string) string {
	return `"$zellij_bin" --config "$HOME/.cache/ash/shells/` + id + `/config.kdl" `
}
