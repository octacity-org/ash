package zellij

import (
	"ash/internal/host"
	"ash/internal/shell"
	"ash/internal/transport"
	"context"
	"strings"
	"testing"
	"time"
)

type fakeTransport struct {
	transport.Transport
	commands []string
	result   transport.ExecResult
	panes    string
	err      error
	results  []transport.ExecResult
}

func (f *fakeTransport) Exec(_ context.Context, _ host.Host, r transport.ExecRequest) (transport.ExecResult, error) {
	f.commands = append(f.commands, r.Command)
	if len(f.results) > 0 {
		result := f.results[0]
		f.results = f.results[1:]
		return result, nil
	}
	if strings.Contains(r.Command, "list-panes") && f.panes != "" {
		return transport.ExecResult{Stdout: f.panes}, nil
	}
	return f.result, f.err
}

const testID = "sh_0123456789abcdef0123456789abcdef"

func TestListOnlyLiveOwnedSessions(t *testing.T) {
	f := &fakeTransport{result: transport.ExecResult{Stdout: "other [Created now]\nash-" + testID + " [Created now]\nash-sh_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa [Created ago] (EXITED - attach to resurrect)\nash-invalid [Created now]\n"}}
	ids, err := New(f).List(context.Background(), host.Host{})
	if err != nil || len(ids) != 1 || ids[0] != testID {
		t.Fatalf("%v %v", ids, err)
	}
}
func TestInvalidIDNeverExecutes(t *testing.T) {
	f := &fakeTransport{}
	b := New(f)
	if err := b.Send(context.Background(), host.Host{}, "../../personal", "x"); err == nil {
		t.Fatal("accepted invalid ID")
	}
	if len(f.commands) != 0 {
		t.Fatal(f.commands)
	}
}
func TestSendQuotesLiteralInput(t *testing.T) {
	f := &fakeTransport{result: transport.ExecResult{Stdout: "ash-" + testID + " [Created now]\n"}}
	f.panes = `[{"id":7,"is_plugin":false}]`
	input := "-a ' $(touch nope)\n"
	if err := New(f).Send(context.Background(), host.Host{}, testID, input); err != nil {
		t.Fatal(err)
	}
	last := f.commands[len(f.commands)-1]
	if !strings.Contains(last, "write-chars --pane-id terminal_7 -- ") || !strings.Contains(last, `'"'"'`) {
		t.Fatal(last)
	}
}
func TestSendBoundsInput(t *testing.T) {
	f := &fakeTransport{}
	if err := New(f).Send(context.Background(), host.Host{}, testID, strings.Repeat("x", shell.MaxInputSize+1)); err == nil || len(f.commands) != 0 {
		t.Fatalf("%v %v", err, f.commands)
	}
}

func TestEmptyAndTruncatedLists(t *testing.T) {
	f := &fakeTransport{result: transport.ExecResult{ExitCode: 1, Stderr: "No active zellij sessions found."}}
	ids, err := New(f).List(context.Background(), host.Host{})
	if err != nil || len(ids) != 0 {
		t.Fatalf("%v %v", ids, err)
	}
	f.result = transport.ExecResult{StdoutTruncated: true}
	if _, err = New(f).List(context.Background(), host.Host{}); err == nil {
		t.Fatal("accepted truncated list")
	}
	f.result = transport.ExecResult{ExitCode: 1, Stderr: "No active zellij sessions found."}
	f.err = context.Canceled
	if _, err = New(f).List(context.Background(), host.Host{}); err != context.Canceled {
		t.Fatalf("suppressed cancellation: %v", err)
	}
}

func readSnapshot(t *testing.T, dump, cursor string, truncated bool) shell.Output {
	t.Helper()
	f := &fakeTransport{results: []transport.ExecResult{
		{Stdout: "ash-" + testID + " [Created now]\n"},
		{Stdout: `[{"id":7,"is_plugin":false}]`},
		{Stdout: dump, StdoutTruncated: truncated},
	}}
	out, err := New(f).Read(context.Background(), host.Host{}, testID, shell.ReadRequest{Cursor: cursor})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReadSnapshotAndIncremental(t *testing.T) {
	first := readSnapshot(t, "hello world", "", false)
	if first.Content != "hello world" || first.Cursor == "" || first.Resync || first.Truncated {
		t.Fatalf("%+v", first)
	}
	second := readSnapshot(t, "hello world!!", first.Cursor, false)
	if second.Content != "!!" || second.Resync || second.Cursor == "" {
		t.Fatalf("%+v", second)
	}
	third := readSnapshot(t, "hello world!!", second.Cursor, false)
	if third.Content != "" || third.Resync {
		t.Fatalf("%+v", third)
	}
}

func TestReadResyncsOnChangedOrInvalidCursor(t *testing.T) {
	stale, err := shell.EncodeCursor(testID, "terminal_7", []byte("different"))
	if err != nil {
		t.Fatal(err)
	}
	out := readSnapshot(t, "hello", stale, false)
	if !out.Resync || out.Content != "hello" || out.Cursor == "" {
		t.Fatalf("%+v", out)
	}
	invalid := readSnapshot(t, "hello", "not-a-cursor", false)
	if !invalid.Resync || invalid.Content != "hello" {
		t.Fatalf("%+v", invalid)
	}
	wrongShell, _ := shell.EncodeCursor("sh_ffffffffffffffffffffffffffffffff", "terminal_7", []byte("hello"))
	if out := readSnapshot(t, "hello", wrongShell, false); !out.Resync {
		t.Fatalf("%+v", out)
	}
}

func TestReadReportsTruncation(t *testing.T) {
	out := readSnapshot(t, "partial", "", true)
	if !out.Truncated || out.Content != "partial" {
		t.Fatalf("%+v", out)
	}
}

func TestCloseAbsentShellCleansOnlyItsConfig(t *testing.T) {
	f := &fakeTransport{results: []transport.ExecResult{{}, {ExitCode: 2, Stderr: `Session: "ash-` + testID + `" not found.`}, {}}}
	if err := New(f).Close(context.Background(), host.Host{}, testID); err != nil {
		t.Fatal(err)
	}
	if len(f.commands) != 3 || !strings.Contains(f.commands[2], "/shells/"+testID+"/config.kdl") || !strings.Contains(f.commands[2], "/shells/"+testID+`/used"`) {
		t.Fatal(f.commands)
	}
}

func TestCreateRecordsMetadataBeforeStarting(t *testing.T) {
	f := &fakeTransport{results: []transport.ExecResult{{}, {}, {Stdout: "ash-" + testID + " [Created now]\n"}}}
	idle := 0 * time.Second
	if err := New(f).Create(context.Background(), host.Host{}, testID, shell.CreateOptions{Name: "build", IdleTimeout: &idle}); err != nil {
		t.Fatal(err)
	}
	create := f.commands[1]
	start := strings.Index(create, "attach --create-background")
	for _, write := range []string{`date +%s > "$ash_dir/used"`, `printf '%s' 'build' > "$ash_dir/name"`, `printf '%s' 0 > "$ash_dir/idle"`} {
		if i := strings.Index(create, write); i < 0 || i > start {
			t.Fatalf("%s is not written before the session starts: %s", write, create)
		}
	}
	if !strings.HasSuffix(create, touch(testID)) {
		t.Fatalf("last use is not refreshed after the session starts: %s", create)
	}
}

func TestStatusesReadShellMetadata(t *testing.T) {
	f := &fakeTransport{results: []transport.ExecResult{
		{Stdout: "ash-" + testID + " [Created now]\n"},
		{Stdout: "now|1000\nshell|" + testID + "|build|0|880\n"},
	}}
	statuses, err := New(f).Statuses(context.Background(), host.Host{})
	if err != nil || len(statuses) != 1 {
		t.Fatalf("%+v %v", statuses, err)
	}
	st := statuses[0]
	if st.ID != testID || st.Name != "build" || st.IdleTimeout == nil || *st.IdleTimeout != 0 || st.Idle != 120*time.Second || st.Busy {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(f.commands[1], "for ash_id in "+testID+";") {
		t.Fatal(f.commands[1])
	}
	// No live shells means no metadata query.
	f = &fakeTransport{result: transport.ExecResult{ExitCode: 1, Stderr: "No active zellij sessions found."}}
	if statuses, err = New(f).Statuses(context.Background(), host.Host{}); err != nil || len(statuses) != 0 || len(f.commands) != 1 {
		t.Fatalf("%+v %v %v", statuses, err, f.commands)
	}
}
