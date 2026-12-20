// Package shell defines persistent remote terminal sessions.
package shell

import (
	"ash/internal/host"
	"context"
	"errors"
	"regexp"
	"time"
)

const MaxInputSize = 64 << 10

// MaxWaitOutputSize bounds the new output accumulated by one Wait call.
const MaxWaitOutputSize = 8 << 20

var (
	ErrInvalidID   = errors.New("invalid shell ID")
	ErrNotFound    = errors.New("shell is not running")
	ErrUnavailable = errors.New("shell backend unavailable")
)
var idPattern = regexp.MustCompile(`^sh_[0-9a-f]{32}$`)

func ValidateID(id string) error {
	if !idPattern.MatchString(id) {
		return ErrInvalidID
	}
	return nil
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidateName accepts shell names of 1 to 64 letters, digits, '.', '_' and
// '-', so backends can store them without quoting concerns.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return errors.New("shell name must be 1-64 letters, digits, '.', '_' or '-'")
	}
	return nil
}

// CreateOptions are the settings recorded with a new shell.
type CreateOptions struct {
	Cwd  string
	Name string
	// IdleTimeout overrides the host's idle timeout when set. Zero keeps the
	// shell until it is closed.
	IdleTimeout *time.Duration
}

// Status describes a live shell for reuse by name and idle expiry. Times are
// measured with the remote clock.
type Status struct {
	ID          string
	Name        string
	IdleTimeout *time.Duration
	// Idle is the time since ASH last used the shell or, where the backend
	// reports it, since the shell last produced output.
	Idle time.Duration
	// Busy reports that a command is running in the shell. Only backends that
	// can tell set it.
	Busy bool
}

// ReadRequest requests either a full snapshot or only output added since a
// previous read identified by Cursor.
type ReadRequest struct {
	Cursor string `json:"cursor,omitempty"`
}

type Output struct {
	Content string `json:"content"`
	// Cursor encodes the consumed prefix of the current snapshot and can be
	// passed to the next ReadRequest.
	Cursor string `json:"cursor"`
	// Truncated reports that the underlying snapshot hit the transport bound.
	Truncated bool `json:"truncated"`
	// Resync reports that the cursor could not be applied, so Content is a full
	// bounded snapshot instead of a suffix.
	Resync bool `json:"resync"`
}
type Info struct {
	ID      string `json:"id"`
	Host    string `json:"host"`
	Backend string `json:"backend"`
	Name    string `json:"name,omitempty"`
	// Reused reports that create returned an existing shell with the
	// requested name; the shell keeps its own working directory and timeout.
	Reused bool `json:"reused,omitempty"`
}

// WaitRequest blocks until new output arrives or a matcher is satisfied.
type WaitRequest struct {
	Cursor  string
	Literal string
	Regex   string
	Timeout time.Duration
}

// WaitResult reports newly observed output and the cursor for the next call.
type WaitResult struct {
	Content   string `json:"content"`
	Cursor    string `json:"cursor"`
	Matched   bool   `json:"matched"`
	Truncated bool   `json:"truncated"`
	Resync    bool   `json:"resync"`
	TimedOut  bool   `json:"timed_out"`
}

// RunResult reports one command run in a shell. ExitCode is nil when the
// command did not finish before the timeout; it keeps running, and Cursor
// continues from the output returned so far.
type RunResult struct {
	ExitCode  *int   `json:"exit_code"`
	Output    string `json:"output"`
	Cursor    string `json:"cursor"`
	TimedOut  bool   `json:"timed_out"`
	Truncated bool   `json:"truncated"`
	Resync    bool   `json:"resync"`
	// WaitUntil is set when the command is still running: passing it as the
	// literal to wait for, from Cursor, waits for the command to finish.
	WaitUntil string `json:"wait_until,omitempty"`
}
type Backend interface {
	Name() string
	Create(context.Context, host.Host, string, CreateOptions) error
	// List returns the IDs of live ASH-owned shells.
	List(context.Context, host.Host) ([]string, error)
	// Statuses returns live shells with their name, timeout and idle time.
	Statuses(context.Context, host.Host) ([]Status, error)
	Send(context.Context, host.Host, string, string) error
	Read(context.Context, host.Host, string, ReadRequest) (Output, error)
	Close(context.Context, host.Host, string) error
}
