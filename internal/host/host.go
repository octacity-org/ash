package host

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"ash/internal/policy"
)

var ErrHostNotFound = errors.New("host not found")

type Host struct {
	Name         string `toml:"-"`
	Address      string `toml:"address"`
	Port         int    `toml:"port"`
	User         string `toml:"user"`
	Identity     string `toml:"identity"`
	SSHAlias     string `toml:"ssh_alias"`
	ShellBackend string `toml:"shell_backend"`
	// ShellIdleTimeout is a Go duration such as "30m"; "0" keeps idle shells.
	// Empty means DefaultShellIdleTimeout.
	ShellIdleTimeout string `toml:"shell_idle_timeout"`
	// MaxShells bounds the live ASH shells on the host; 0 means DefaultMaxShells.
	MaxShells int           `toml:"max_shells"`
	Policy    policy.Policy `toml:"policy"`

	// Resolved from an OpenSSH alias at startup. They are never exposed through
	// `ash hosts` and are not part of the configuration file.
	Identities   []string `toml:"-"`
	AgentSocket  string   `toml:"-"`
	HostKeyAlias string   `toml:"-"`
	// KnownHostsFiles are the alias's UserKnownHostsFile candidates; empty
	// means the transport's default known_hosts file.
	KnownHostsFiles []string `toml:"-"`
}

const (
	DefaultShellIdleTimeout = time.Hour
	DefaultMaxShells        = 8
	HardMaxShells           = 100
)

// ValidateShellSettings checks shell_idle_timeout and max_shells.
func (h Host) ValidateShellSettings() error {
	if h.ShellIdleTimeout != "" {
		d, err := time.ParseDuration(h.ShellIdleTimeout)
		if err != nil || d < 0 {
			return fmt.Errorf("shell_idle_timeout must be a non-negative duration such as \"30m\" or \"0\"")
		}
	}
	if h.MaxShells < 0 || h.MaxShells > HardMaxShells {
		return fmt.Errorf("max_shells must be between 0 and %d", HardMaxShells)
	}
	return nil
}

// ShellIdle returns how long a shell may stay unused before ASH closes it;
// zero keeps idle shells. Invalid values are rejected when the configuration
// loads.
func (h Host) ShellIdle() time.Duration {
	if h.ShellIdleTimeout == "" {
		return DefaultShellIdleTimeout
	}
	d, err := time.ParseDuration(h.ShellIdleTimeout)
	if err != nil || d < 0 {
		return DefaultShellIdleTimeout
	}
	return d
}

// ShellLimit returns the maximum number of live ASH shells on the host.
func (h Host) ShellLimit() int {
	if h.MaxShells <= 0 {
		return DefaultMaxShells
	}
	return h.MaxShells
}

type Registry struct{ hosts map[string]Host }

func New(hosts map[string]Host) *Registry {
	copyHosts := make(map[string]Host, len(hosts))
	for name, h := range hosts {
		h.Name = name
		copyHosts[name] = h
	}
	return &Registry{hosts: copyHosts}
}
func (r *Registry) Get(name string) (Host, error) {
	h, ok := r.hosts[name]
	if !ok {
		return Host{}, fmt.Errorf("%w: %q", ErrHostNotFound, name)
	}
	return h, nil
}
func (r *Registry) List() []Host {
	out := make([]Host, 0, len(r.hosts))
	for _, h := range r.hosts {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
