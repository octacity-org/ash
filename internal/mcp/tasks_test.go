package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"ash/internal/host"
	"ash/internal/policy"
	"ash/internal/service"
	"ash/internal/transport"
)

// rawClient speaks the 2026-07-28 protocol directly, so tests can observe
// task results that the SDK client does not model.
type rawClient struct {
	t    *testing.T
	conn sdk.Connection
	next atomic.Int64
}

func newRawClient(t *testing.T, server *sdk.Server) *rawClient {
	t.Helper()
	ctx := context.Background()
	st, ct := sdk.NewInMemoryTransports()
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	conn, err := ct.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &rawClient{t: t, conn: conn}
}

func requestMeta(tasks bool) map[string]any {
	caps := map[string]any{}
	if tasks {
		caps["extensions"] = map[string]any{tasksExtension: map[string]any{}}
	}
	return map[string]any{
		"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
		"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "test", "version": "1"},
		"io.modelcontextprotocol/clientCapabilities": caps,
	}
}

// call sends one request and returns its result object or JSON-RPC error.
func (c *rawClient) call(method string, tasks bool, params map[string]any) (map[string]any, *jsonrpc.Error) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = requestMeta(tasks)
	data, err := json.Marshal(params)
	if err != nil {
		c.t.Fatal(err)
	}
	id, err := jsonrpc.MakeID(float64(c.next.Add(1)))
	if err != nil {
		c.t.Fatal(err)
	}
	if err := c.conn.Write(ctx, &jsonrpc.Request{ID: id, Method: method, Params: data}); err != nil {
		c.t.Fatal(err)
	}
	for {
		msg, err := c.conn.Read(ctx)
		if err != nil {
			c.t.Fatalf("%s: %v", method, err)
		}
		resp, ok := msg.(*jsonrpc.Response)
		if !ok || resp.ID != id {
			continue
		}
		if resp.Error != nil {
			var wire *jsonrpc.Error
			raw, _ := json.Marshal(resp.Error)
			if err := json.Unmarshal(raw, &wire); err != nil || wire.Code == 0 {
				c.t.Fatalf("%s: unexpected error %v", method, resp.Error)
			}
			return nil, wire
		}
		var out map[string]any
		if err := json.Unmarshal(resp.Result, &out); err != nil {
			c.t.Fatal(err)
		}
		return out, nil
	}
}

func (c *rawClient) mustCall(method string, tasks bool, params map[string]any) map[string]any {
	c.t.Helper()
	out, rpcErr := c.call(method, tasks, params)
	if rpcErr != nil {
		c.t.Fatalf("%s: %+v", method, rpcErr)
	}
	return out
}

// pollTask polls tasks/get until the task leaves the working state.
func (c *rawClient) pollTask(id string) map[string]any {
	c.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		task := c.mustCall("tasks/get", true, map[string]any{"taskId": id})
		if task["status"] != "working" {
			return task
		}
		time.Sleep(5 * time.Millisecond)
	}
	c.t.Fatalf("task %s still working", id)
	return nil
}

// gateTransport blocks Exec until released or canceled. entered receives a
// value once Exec has started.
type gateTransport struct {
	transport.Transport
	release  chan struct{}
	canceled chan struct{}
	entered  chan struct{}
}

func newGateTransport() *gateTransport {
	return &gateTransport{release: make(chan struct{}), canceled: make(chan struct{}), entered: make(chan struct{}, 1)}
}

func (g *gateTransport) Exec(ctx context.Context, _ host.Host, _ transport.ExecRequest) (transport.ExecResult, error) {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	select {
	case <-g.release:
		return transport.ExecResult{Stdout: "done\n"}, nil
	case <-ctx.Done():
		close(g.canceled)
		return transport.ExecResult{}, ctx.Err()
	}
}

func execServer(tr transport.Transport, pol policy.Policy) *sdk.Server {
	return New(service.New(host.New(map[string]host.Host{"h": {Policy: pol}}), tr), nil)
}

func TestToolCallRunsAsTaskWhenClientSupportsTasks(t *testing.T) {
	tr := newGateTransport()
	c := newRawClient(t, execServer(tr, policy.Policy{Exec: true}))
	created := c.mustCall("tools/call", true, map[string]any{"name": "ash_exec", "arguments": map[string]any{"host": "h", "command": "sleep 1"}})
	if created["resultType"] != "task" || created["status"] != "working" {
		t.Fatalf("expected a working task: %+v", created)
	}
	id, _ := created["taskId"].(string)
	if len(id) < 32 {
		t.Fatalf("task id must be unguessable: %+v", created)
	}
	if v, ok := created["ttlMs"]; !ok || v != nil {
		t.Fatalf("running task ttlMs must be null: %+v", created)
	}
	if v, _ := created["pollIntervalMs"].(float64); v <= 0 {
		t.Fatalf("missing poll interval: %+v", created)
	}
	if _, err := time.Parse(time.RFC3339, created["createdAt"].(string)); err != nil {
		t.Fatalf("createdAt: %v", err)
	}
	if task := c.mustCall("tasks/get", true, map[string]any{"taskId": id}); task["status"] != "working" || task["resultType"] != "complete" {
		t.Fatalf("expected working: %+v", task)
	}
	close(tr.release)
	task := c.pollTask(id)
	if task["status"] != "completed" || task["resultType"] != "complete" {
		t.Fatalf("expected completed: %+v", task)
	}
	result, _ := task["result"].(map[string]any)
	structured, _ := result["structuredContent"].(map[string]any)
	if structured["stdout"] != "done\n" || result["isError"] == true {
		t.Fatalf("unexpected result: %+v", task)
	}
	if v, _ := task["ttlMs"].(float64); v <= 0 {
		t.Fatalf("finished task needs a ttl: %+v", task)
	}
}

func TestWaitAndClientsWithoutTasksStaySynchronous(t *testing.T) {
	tr := newGateTransport()
	close(tr.release)
	c := newRawClient(t, execServer(tr, policy.Policy{Exec: true}))
	for name, call := range map[string]struct {
		tasks bool
		args  map[string]any
	}{
		"wait":     {true, map[string]any{"host": "h", "command": "true", "wait": true}},
		"no tasks": {false, map[string]any{"host": "h", "command": "true"}},
	} {
		res := c.mustCall("tools/call", call.tasks, map[string]any{"name": "ash_exec", "arguments": call.args})
		structured, _ := res["structuredContent"].(map[string]any)
		if _, isTask := res["taskId"]; isTask || res["resultType"] == "task" || structured["stdout"] != "done\n" {
			t.Fatalf("%s: expected an inline result: %+v", name, res)
		}
	}
	res := c.mustCall("tools/call", true, map[string]any{"name": "ash_hosts", "arguments": map[string]any{}})
	if res["resultType"] == "task" {
		t.Fatalf("quick tools must stay inline: %+v", res)
	}
}

func TestTaskCancelStopsTheCall(t *testing.T) {
	tr := newGateTransport()
	c := newRawClient(t, execServer(tr, policy.Policy{Exec: true}))
	created := c.mustCall("tools/call", true, map[string]any{"name": "ash_exec", "arguments": map[string]any{"host": "h", "command": "sleep 100"}})
	id := created["taskId"].(string)
	// Cancel once the call is running remotely; a cancel before that stops
	// the call before it reaches the transport at all.
	select {
	case <-tr.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the call never reached the transport")
	}
	if ack := c.mustCall("tasks/cancel", true, map[string]any{"taskId": id}); ack["resultType"] != "complete" {
		t.Fatalf("cancel ack: %+v", ack)
	}
	select {
	case <-tr.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not reach the transport")
	}
	if task := c.pollTask(id); task["status"] != "cancelled" {
		t.Fatalf("expected cancelled: %+v", task)
	}
}

func TestToolErrorCompletesTaskWithIsError(t *testing.T) {
	c := newRawClient(t, execServer(newGateTransport(), policy.Policy{}))
	created := c.mustCall("tools/call", true, map[string]any{"name": "ash_exec", "arguments": map[string]any{"host": "h", "command": "true"}})
	task := c.pollTask(created["taskId"].(string))
	result, _ := task["result"].(map[string]any)
	if task["status"] != "completed" || result["isError"] != true {
		t.Fatalf("a denied call is a completed task with isError: %+v", task)
	}
}

func TestTaskMethodsRequireCapabilityAndKnownTask(t *testing.T) {
	c := newRawClient(t, execServer(newGateTransport(), policy.Policy{Exec: true}))
	for _, method := range []string{"tasks/get", "tasks/cancel"} {
		if _, rpcErr := c.call(method, false, map[string]any{"taskId": "x"}); rpcErr == nil || rpcErr.Code != -32021 {
			t.Fatalf("%s without capability: %+v", method, rpcErr)
		}
		if _, rpcErr := c.call(method, true, map[string]any{"taskId": "missing"}); rpcErr == nil || rpcErr.Code != -32602 {
			t.Fatalf("%s unknown task: %+v", method, rpcErr)
		}
	}
}

func TestDiscoverAdvertisesTasksExtension(t *testing.T) {
	c := newRawClient(t, execServer(newGateTransport(), policy.Policy{}))
	res := c.mustCall("server/discover", false, nil)
	caps, _ := res["capabilities"].(map[string]any)
	extensions, _ := caps["extensions"].(map[string]any)
	if _, ok := extensions[tasksExtension]; !ok {
		t.Fatalf("tasks extension not advertised: %+v", res)
	}
}

func TestAsyncToolsDocumentWait(t *testing.T) {
	ctx := context.Background()
	st, ct := sdk.NewInMemoryTransports()
	ss, err := execServer(nil, policy.Policy{}).Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		schema, _ := json.Marshal(tool.InputSchema)
		hasWait := strings.Contains(string(schema), `"wait"`)
		if hasWait != asyncTools[tool.Name] {
			t.Fatalf("%s: wait in schema = %v, async = %v", tool.Name, hasWait, asyncTools[tool.Name])
		}
	}
}
