package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// tasksExtension identifies the MCP tasks extension. A client that declares it
// on a tools/call request may receive a task handle instead of the result, and
// then polls tasks/get until the task finishes.
const tasksExtension = "io.modelcontextprotocol/tasks"

const (
	taskPollInterval = time.Second
	// taskRetention is how long a finished task stays readable.
	taskRetention = time.Hour

	codeInvalidParams           = -32602
	codeInternalError           = -32603
	codeMissingClientCapability = -32021
)

// asyncTools run as tasks by default when the client supports tasks. Other
// tools are quick and always answer inline.
var asyncTools = map[string]bool{
	"ash_exec":       true,
	"ash_shell_wait": true,
	"ash_shell_run":  true,
	"ash_download":   true,
	"ash_upload":     true,
}

// taskWire is the Task object returned by tools/call (resultType "task") and
// tasks/get (resultType "complete").
type taskWire struct {
	sdk.ResultBase
	ResultType     string          `json:"resultType"`
	TaskID         string          `json:"taskId"`
	Status         string          `json:"status"`
	StatusMessage  string          `json:"statusMessage,omitempty"`
	CreatedAt      string          `json:"createdAt"`
	LastUpdatedAt  string          `json:"lastUpdatedAt"`
	TTLMs          *int64          `json:"ttlMs"`
	PollIntervalMs int64           `json:"pollIntervalMs,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	Error          *jsonrpc.Error  `json:"error,omitempty"`
}

type taskParams struct {
	sdk.ParamsBase
	TaskID string `json:"taskId"`
}

// taskAck is the empty acknowledgement returned by tasks/cancel.
type taskAck struct {
	sdk.ResultBase
	ResultType string `json:"resultType"`
}

type task struct {
	id        string
	tool      string
	created   time.Time
	updated   time.Time
	status    string
	message   string
	result    json.RawMessage
	err       *jsonrpc.Error
	cancel    context.CancelFunc
	cancelled bool
}

func (t *task) terminal() bool { return t.status != "working" }

// taskStore keeps the tasks of one ASH MCP server process in memory. Tasks do
// not survive the process; a persistent shell is the tool for work that must.
type taskStore struct {
	mu    sync.Mutex
	tasks map[string]*task
	now   func() time.Time
}

func registerTasks(server *sdk.Server) {
	store := &taskStore{tasks: map[string]*task{}, now: time.Now}
	server.AddReceivingMiddleware(store.middleware)
	if err := sdk.AddReceivingCustomMethod(server, "tasks/get", store.get); err != nil {
		panic(err)
	}
	if err := sdk.AddReceivingCustomMethod(server, "tasks/cancel", store.cancelTask); err != nil {
		panic(err)
	}
}

// middleware turns calls to async tools into tasks for clients that declare
// the tasks extension on the request and did not ask to wait.
func (s *taskStore) middleware(next sdk.MethodHandler) sdk.MethodHandler {
	return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
		if method != "tools/call" {
			return next(ctx, method, req)
		}
		params, ok := req.GetParams().(*sdk.CallToolParamsRaw)
		if !ok || !asyncTools[params.Name] || !declaresTasks(params.GetMeta()) || wantsWait(params.Arguments) {
			return next(ctx, method, req)
		}
		return s.start(ctx, params.Name, func(ctx context.Context) (sdk.Result, error) {
			return next(ctx, method, req)
		})
	}
}

// start records a working task before returning it, so tasks/get resolves as
// soon as the client sees the task ID, then runs the call in the background.
func (s *taskStore) start(parent context.Context, tool string, run func(context.Context) (sdk.Result, error)) (*taskWire, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	// The request context ends with the tools/call response; the task keeps
	// its values but is canceled only through tasks/cancel.
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	now := s.now()
	t := &task{id: hex.EncodeToString(raw[:]), tool: tool, created: now, updated: now, status: "working", message: tool + " is running", cancel: cancel}
	s.mu.Lock()
	s.purge(now)
	s.tasks[t.id] = t
	wire := t.wire("task")
	s.mu.Unlock()
	go func() {
		defer cancel()
		res, err := run(ctx)
		s.finish(t, res, err)
	}()
	return wire, nil
}

func (s *taskStore) finish(t *task, res sdk.Result, err error) {
	var data json.RawMessage
	if err == nil {
		data, err = json.Marshal(res)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t.updated = s.now()
	switch {
	case t.cancelled:
		t.status, t.message = "cancelled", t.tool+" was cancelled"
	case err != nil:
		var wire *jsonrpc.Error
		if !errors.As(err, &wire) {
			wire = &jsonrpc.Error{Code: codeInternalError, Message: err.Error()}
		}
		t.status, t.message, t.err = "failed", t.tool+" failed: "+wire.Message, wire
	default:
		t.status, t.message, t.result = "completed", t.tool+" finished", data
	}
}

func (s *taskStore) get(_ context.Context, _ *sdk.ServerSession, p *taskParams) (*taskWire, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.lookup(p)
	if err != nil {
		return nil, err
	}
	return t.wire("complete"), nil
}

// cancelTask signals cancellation. The task becomes cancelled when its call
// returns; a task that already finished keeps its outcome.
func (s *taskStore) cancelTask(_ context.Context, _ *sdk.ServerSession, p *taskParams) (*taskAck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.lookup(p)
	if err != nil {
		return nil, err
	}
	if !t.terminal() {
		t.cancelled = true
		t.cancel()
	}
	return &taskAck{ResultType: "complete"}, nil
}

// lookup requires the caller's lock.
func (s *taskStore) lookup(p *taskParams) (*task, error) {
	if !declaresTasks(p.GetMeta()) {
		data, _ := json.Marshal(map[string]any{"requiredCapabilities": map[string]any{"extensions": map[string]any{tasksExtension: map[string]any{}}}})
		return nil, &jsonrpc.Error{Code: codeMissingClientCapability, Message: "Missing required client capability", Data: data}
	}
	s.purge(s.now())
	t, ok := s.tasks[p.TaskID]
	if !ok {
		return nil, &jsonrpc.Error{Code: codeInvalidParams, Message: "Failed to retrieve task: Task not found"}
	}
	return t, nil
}

// purge drops finished tasks past their retention. It requires the lock.
func (s *taskStore) purge(now time.Time) {
	for id, t := range s.tasks {
		if t.terminal() && now.Sub(t.updated) > taskRetention {
			delete(s.tasks, id)
		}
	}
}

// wire requires the caller's lock.
func (t *task) wire(resultType string) *taskWire {
	w := &taskWire{
		ResultType:     resultType,
		TaskID:         t.id,
		Status:         t.status,
		StatusMessage:  t.message,
		CreatedAt:      t.created.UTC().Format(time.RFC3339Nano),
		LastUpdatedAt:  t.updated.UTC().Format(time.RFC3339Nano),
		PollIntervalMs: taskPollInterval.Milliseconds(),
		Result:         t.result,
		Error:          t.err,
	}
	// A running task has no expiry; a finished one is kept for taskRetention.
	if t.terminal() {
		ttl := (t.updated.Sub(t.created) + taskRetention).Milliseconds()
		w.TTLMs = &ttl
	}
	return w
}

// declaresTasks reports whether a request's per-request client capabilities
// include the tasks extension.
func declaresTasks(meta map[string]any) bool {
	caps, _ := meta[sdk.MetaKeyClientCapabilities].(map[string]any)
	extensions, _ := caps["extensions"].(map[string]any)
	_, ok := extensions[tasksExtension]
	return ok
}

func wantsWait(arguments json.RawMessage) bool {
	var in struct {
		Wait bool `json:"wait"`
	}
	_ = json.Unmarshal(arguments, &in)
	return in.Wait
}
