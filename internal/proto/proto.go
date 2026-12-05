// Package proto implements the broker socket protocol, version 1. The
// contract is docs/protocol.md; this package holds the framing, the
// message envelopes and the shared types so the broker, the attach client
// and the MCP server agree byte for byte.
package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Version is the protocol version this package speaks.
const Version = 1

// MaxFrame is the largest frame length (type byte plus payload).
const MaxFrame = 1 << 20

// Frame types.
const (
	FrameJSON byte = 'j'
	FrameData byte = 'd'
)

// Roles a client may request in hello.
const (
	RoleAgent   = "agent"
	RolePerson  = "person"
	RoleControl = "control"
	RoleInfo    = "info"
)

// Assurance levels (docs/protocol.md section 6).
const (
	AssuranceStrong   = "strong"
	AssuranceConfined = "confined"
	AssuranceWeak     = "weak"
	AssuranceInsecure = "insecure"
)

// Why an agent is weak (the agent's verdict, the person's status line and
// State.AssuranceReason). An agent that `cotty agent` started can still be
// weak: the broker trusts only what its own, root-owned cotty binary
// reports, and a launcher without Landlock confines too little.
const (
	// WeakUnconfined: not started with `cotty agent`, or its confinement
	// could not be verified.
	WeakUnconfined = "unconfined"
	// WeakUntrustedBinary: the cotty binary behind the agent (or the
	// broker's own) is not root-owned in a root-owned path, or the agent
	// was started by another cotty binary than the broker's; the broker
	// cannot trust what that binary reports, so the agent's session
	// binding is not enforced either.
	WeakUntrustedBinary = "untrusted_binary"
	// WeakNoLandlock: started with `cotty agent --allow-no-landlock` on a
	// kernel without Landlock.
	WeakNoLandlock = "no_landlock"
)

// WeakReason words a weak kind for people, short enough for the status
// line and `cotty ls`.
func WeakReason(kind string) string {
	switch kind {
	case WeakUntrustedBinary:
		return "untrusted cotty binary"
	case WeakNoLandlock:
		return "agent without Landlock"
	}
	return "agent not started with cotty agent"
}

// Error codes (docs/protocol.md section 11).
const (
	ErrHelloRequired       = "hello_required"
	ErrVersionUnsupported  = "version_unsupported"
	ErrRoleDenied          = "role_denied"
	ErrNotShared           = "not_shared"
	ErrCodeRequired        = "code_required"
	ErrCodeInvalid         = "code_invalid"
	ErrRateLimited         = "rate_limited"
	ErrApprovalDenied      = "approval_denied"
	ErrApprovalUnavailable = "approval_unavailable" // reserved: brokers ask for the code instead (review N11)
	ErrBadRequest          = "bad_request"
	ErrUnknownOp           = "unknown_op"
	ErrForbidden           = "forbidden"
	ErrPrivateMode         = "private_mode"
	ErrSecretInputActive   = "secret_input_active"
	ErrKeyboardHeld        = "keyboard_held"
	ErrPersonTyping        = "person_typing"
	ErrConfirmationPending = "confirmation_pending"
	ErrPolicyDenied        = "policy_denied"
	ErrNoPending           = "no_pending"
	ErrUnknownSecret       = "unknown_secret"
	ErrUnsupported         = "unsupported"
	ErrSessionEnded        = "session_ended"
	ErrInternal            = "internal"
	// ErrConfinementRequired: the session was started or shared with
	// --require-confined and the agent peer is not confined.
	ErrConfinementRequired = "confinement_required"
	// ErrConfirmationStale: the held agent line changed on screen after it
	// was shown to the person; it can only be denied.
	ErrConfirmationStale = "confirmation_stale"
	// ErrTooManyRequests: a per-connection or per-session cap was hit.
	ErrTooManyRequests = "too_many_requests"
	// ErrSecretUnavailable: the secret is configured but its value could
	// not be read or put on the masking list now (term_mask).
	ErrSecretUnavailable = "secret_unavailable"
	// ErrAgentHost: the session's terminal hosts an agent (a `cotty agent`
	// or `cotty mcp` runs on it, or the peer itself runs in the session);
	// no agent may reach it (docs/protocol.md section 4).
	ErrAgentHost = "agent_host"
	// ErrNotBound: the agent was started by `cotty agent` without this
	// session in its binding (--session).
	ErrNotBound = "not_bound"
	// ErrKeyPending: a key sequence that someone else started at the
	// shell's line editor (a lone Esc, C-x, C-], a numeric argument) is
	// still waiting for its next key; the agent's first byte would finish
	// it instead of being typed.
	ErrKeyPending = "key_pending"
)

// ErrFrameTooLarge is returned for frames above MaxFrame.
var ErrFrameTooLarge = errors.New("proto: frame too large")

// Frame is one decoded frame.
type Frame struct {
	Type    byte
	Payload []byte
}

// WriteFrame writes one frame. Callers serialize writes on a connection.
func WriteFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload)+1 > MaxFrame {
		return ErrFrameTooLarge
	}
	buf := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(payload)+1))
	buf[4] = typ
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	clear(buf)
	return err
}

// ReadFrame reads one frame.
func ReadFrame(r io.Reader) (Frame, error) { return ReadFrameMax(r, MaxFrame) }

// ReadFrameMax reads one frame of at most max bytes. The payload buffer
// grows with the bytes that actually arrive, so a header that announces a
// large frame costs nothing until the peer sends it.
func ReadFrameMax(r io.Reader, max uint32) (Frame, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:4]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n == 0 || n > max || n > MaxFrame {
		return Frame{}, ErrFrameTooLarge
	}
	if _, err := io.ReadFull(r, hdr[4:5]); err != nil {
		return Frame{}, unexpected(err)
	}
	want := int64(n - 1)
	var buf bytes.Buffer
	buf.Grow(int(min(want, 4096)))
	got, err := buf.ReadFrom(io.LimitReader(r, want))
	if err != nil {
		return Frame{}, unexpected(err)
	}
	if got != want {
		return Frame{}, io.ErrUnexpectedEOF
	}
	return Frame{Type: hdr[4], Payload: buf.Bytes()}, nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// WriteJSON marshals v and writes it as a JSON frame.
func WriteJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, FrameJSON, b)
}

// Request is a client request.
type Request struct {
	ID   int64           `json:"id"`
	Op   string          `json:"op"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Error is the error object of a failed response.
type Error struct {
	Code         string `json:"code"`
	Message      string `json:"message,omitempty"`
	RetryAfterMS int64  `json:"retry_after_ms,omitempty"`
	// Challenge comes with code_required and code_invalid.
	Challenge *Challenge `json:"challenge,omitempty"`
}

func (e *Error) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// Errorf builds an Error with a formatted message.
func Errorf(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Response answers a request.
type Response struct {
	ID     int64  `json:"id"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  *Error `json:"error,omitempty"`
}

// RawResponse is a response as a client decodes it.
type RawResponse struct {
	ID     int64           `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
	// Event and Data are set instead for events.
	Event string          `json:"event,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// Event is an unsolicited broker message.
type Event struct {
	Event string `json:"event"`
	Data  any    `json:"data,omitempty"`
}

// Event names.
const (
	EventState         = "state"
	EventOutput        = "output"
	EventStatus        = "status"
	EventAttachRequest = "attach_request"
	EventEnded         = "ended"
	// EventAttachAnswer tells a requester that has not been admitted yet
	// (it waits at the code prompt) what the attached person answered to
	// its attach request: {"accepted": bool}. Sent only to a connection
	// that raised a request before proving the code (AttachRequest.Kind
	// "code"); after a refusal the broker closes the connection.
	EventAttachAnswer = "attach_answer"
	// EventInfo carries the info result to a watch connection (info role,
	// person peers) whenever it changed.
	EventInfo = "info"
)

// Hello is the hello request's args.
type Hello struct {
	V      int    `json:"v"`
	Role   string `json:"role"`
	Client string `json:"client,omitempty"`
	Rows   int    `json:"rows,omitempty"`
	Cols   int    `json:"cols,omitempty"`
	// Auth asks for admission by a shared secret (AuthCreator or
	// AuthCode); the secret itself never crosses the socket (auth.go).
	// AuthDetached asks for a control connection that may only end a
	// session nobody is attached to.
	Auth string `json:"auth,omitempty"`
	// Nonce is the client's fresh nonce for the admission proofs (hex).
	Nonce string `json:"nonce,omitempty"`
	// Proof is the client's proof for the broker's last challenge on this
	// connection (hex); empty asks for a challenge.
	Proof string `json:"proof,omitempty"`
	// Features lists what the client can do beyond protocol version 1 as
	// first published (FeatureAttachPrompt). Unknown entries are ignored.
	Features []string `json:"features,omitempty"`
}

// Client features (Hello.Features).
const (
	// FeatureAttachPrompt: the attach client shows attach requests in a
	// prompt of its own (y allows, n refuses) and can show the reattach
	// code there and copy it to the person's clipboard. The broker asks
	// such a client before the requester proved the code (docs/protocol.md
	// section 7).
	FeatureAttachPrompt = "attach-prompt"
)

// HasFeature reports whether a hello lists feature f.
func (h Hello) HasFeature(f string) bool {
	for _, x := range h.Features {
		if x == f {
			return true
		}
	}
	return false
}

// HelloResult is the hello response.
type HelloResult struct {
	V               int    `json:"v"`
	Session         string `json:"session"`
	Role            string `json:"role"`
	Assurance       string `json:"assurance"`
	AssuranceReason string `json:"assurance_reason,omitempty"`
	BrokerPID       int    `json:"broker_pid"`
	Policy          string `json:"policy"`
	Shared          bool   `json:"shared"`
	// Admission is how the broker admitted a person or control
	// connection: creator, code, code+approval (the code, then the
	// attached person approved), approval (the attached person approved
	// and the guard vouches for the broker; no secret) or insecure.
	Admission string `json:"admission,omitempty"`
	// ServerProof is the broker's proof that it knows the secret the
	// client proved (creator and code admission only).
	ServerProof string `json:"server_proof,omitempty"`
	// Person, on an info hello: the broker classified the peer as a
	// person (it gets the person's view of info and may watch).
	Person bool `json:"person,omitempty"`
}

// Info is the info result.
type Info struct {
	Session   string `json:"session"`
	Created   string `json:"created"`
	BrokerPID int    `json:"broker_pid"`
	Shared    bool   `json:"shared"`
	Policy    string `json:"policy"`
	Persons   int    `json:"persons"`
	Agents    int    `json:"agents"`
	// IdleAgents counts the agents bound to this session by `cotty agent`
	// whose launcher runs but whose MCP server is not connected (it
	// connects at its first tool call and may drop when idle). Only
	// confined agents, whose binding the broker reads from the trusted
	// init stage, are counted; a weak agent counts only while connected.
	// Given to persons and control connections only.
	IdleAgents int `json:"idle_agents,omitempty"`
	Rows       int `json:"rows"`
	Cols       int `json:"cols"`
	// Assurance and AssuranceReason are the session's (State); empty
	// from an older broker.
	Assurance       string `json:"assurance,omitempty"`
	AssuranceReason string `json:"assurance_reason,omitempty"`
	// RequireConfined: agents with assurance weak are refused.
	RequireConfined bool `json:"require_confined,omitempty"`
	// HostsAgent: the session's terminal runs an agent (it is out of
	// every agent's reach meanwhile). Persons and control only.
	HostsAgent bool `json:"hosts_agent,omitempty"`
	// Attention is what waits for the person, without content: given to
	// persons and control connections only, nil when nothing waits.
	Attention *Attention `json:"attention,omitempty"`
}

// Attention is what in a session waits for the person, as the info op
// and the watch events tell it to a process the broker classifies as a
// person (the session manager). It carries no terminal content: program
// names and flags only, which a process of the user can also read in
// /proc, and broker state that says only that something waits.
type Attention struct {
	// SecretPrompt is the program reading at a lit secret prompt (name,
	// trust for the lock colour, agent_started).
	SecretPrompt *Program `json:"secret_prompt,omitempty"`
	// KeyboardRequest: an agent asked for the keyboard.
	KeyboardRequest bool `json:"keyboard_request,omitempty"`
	// Confirmation: an agent line waits for the person's answer under the
	// confirm policy (the line itself is not given).
	Confirmation bool `json:"confirmation,omitempty"`
	// AttachRequests counts person attach requests waiting for approval.
	AttachRequests int `json:"attach_requests,omitempty"`
}

// Program describes the foreground process of the session.
type Program struct {
	PID          int    `json:"pid"`
	Name         string `json:"name"`
	Exe          string `json:"exe,omitempty"`
	Trust        string `json:"trust"` // "system" or "other"
	AgentStarted bool   `json:"agent_started"`
	// Pipeline names every member of the foreground process group when
	// it has more than one (the lock judges all of them).
	Pipeline []string `json:"pipeline,omitempty"`
	// SetuidRoot: the process runs setuid root for the user (sudo, su,
	// passwd); broker-internal, never sent.
	SetuidRoot bool `json:"-"`
	// Exception: the program is outside the session and opened its
	// terminal through cotty-guard's exception list (a pinentry-curses
	// started by gpg-agent with GPG_TTY).
	Exception bool `json:"exception,omitempty"`
	// Outside: without the guard's answer, the broker found the program
	// outside the session holding its terminal while a job read with echo
	// off (never trusted as a system prompt).
	Outside bool `json:"outside,omitempty"`
	// Parent names the parent of an exception or outside program: the
	// process that receives what it reads (gpg-agent for a pinentry).
	Parent string `json:"parent,omitempty"`
	// Root: a member of the foreground job runs with effective uid 0
	// (sudo, su, a root shell): what is typed there runs as root. Read
	// from /proc by the broker (issue #21).
	Root bool `json:"root,omitempty"`
}

// Program trust levels (the lock colour).
const (
	TrustSystem = "system" // green lock
	TrustOther  = "other"  // amber lock
)

// Confirmation is a held agent line.
type Confirmation struct {
	// Line is the masked screen line at the cursor when the agent's Enter
	// was held.
	Line string `json:"line"`
	// Typed is what the agent itself sent (masked), to compare with Line.
	Typed string `json:"typed"`
	// Mismatch is true when Line does not end with Typed (something else
	// drew on the cursor line); the person should deny.
	Mismatch bool `json:"mismatch,omitempty"`
}

// Shell is what OSC 133 shell integration marks tell (hints only), plus
// LineEditor, which the broker reads from the kernel.
type Shell struct {
	Integration bool   `json:"integration"`
	AtPrompt    bool   `json:"at_prompt"`
	LastCommand string `json:"last_command"`
	ExitCode    *int   `json:"exit_code"`
	// Marks counts the prompt start (A) and command finished (D) marks
	// seen; it does not move while private mode is on. A hint, like the
	// marks themselves.
	Marks int64 `json:"marks"`
	// LineEditor is true when a shell waits at its line editor: the
	// foreground process group is the session's shell (or a single
	// process running a shell binary) and the terminal is in the mode a
	// line editor uses (not canonical, no echo). It comes from the PTY
	// and /proc, not from what programs print. Nil from a broker that
	// does not report it.
	LineEditor *bool `json:"line_editor,omitempty"`
	// Running is true between the command executed mark (C) and its
	// finished mark (D): the last command has not ended, and ExitCode is
	// nil (an exit code shown next to a running command was the previous
	// command's). A hint, like the marks.
	Running bool `json:"running,omitempty"`
}

// State is the session state object (docs/protocol.md section 8).
type State struct {
	Session               string        `json:"session"`
	Keyboard              string        `json:"keyboard"`
	PersonTyping          bool          `json:"person_typing"`
	AgentMayType          bool          `json:"agent_may_type"`
	SecretInput           string        `json:"secret_input"`
	SecretProgram         *Program      `json:"secret_program"`
	Foreground            *Program      `json:"foreground"`
	Private               bool          `json:"private"`
	Policy                string        `json:"policy"`
	PendingConfirmation   *Confirmation `json:"pending_confirmation"`
	Shell                 Shell         `json:"shell"`
	AltScreen             bool          `json:"alt_screen"`
	Rows                  int           `json:"rows"`
	Cols                  int           `json:"cols"`
	Persons               int           `json:"persons"`
	Agents                int           `json:"agents"`
	Shared                bool          `json:"shared"`
	Assurance             string        `json:"assurance"`
	AgentRequestsKeyboard bool          `json:"agent_requests_keyboard"`
	CursorSince           int64         `json:"cursor_since"`
	// RequireConfined is true when agent connections with assurance weak
	// are refused (--require-confined).
	RequireConfined bool `json:"require_confined"`
	// AssuranceReason says in a few words why the assurance is weak
	// (proto.WeakReason); empty otherwise.
	AssuranceReason string `json:"assurance_reason,omitempty"`
}

// Keyboard values.
const (
	KeyboardHeld = "held"
	KeyboardFree = "free"
)

// Secret input values.
const (
	SecretActive = "active"
	SecretNone   = "none"
)

// Policies.
const (
	PolicyAuto    = "auto"
	PolicyConfirm = "confirm"
)

// AttachRequest describes a person connection waiting for approval.
type AttachRequest struct {
	ID       int64    `json:"id"`
	PID      int      `json:"pid"`
	Exe      string   `json:"exe"`
	TTY      string   `json:"tty"`
	Chain    []string `json:"chain"`
	Role     string   `json:"role"`
	Started  string   `json:"started"`
	Deadline string   `json:"deadline"`
	// Kind tells what the requester has done so far: "" (it proved the
	// reattach code), "code" (it has not: allowing it lets it in once it
	// enters the code, which the attached client may copy to the
	// clipboard for it) or "approval" (it has not and will not: the guard
	// vouches for the broker to it, and allowing it admits it).
	Kind string `json:"kind,omitempty"`
}

// Attach request kinds (AttachRequest.Kind).
const (
	AttachKindCode     = "code"
	AttachKindApproval = "approval"
)

// Status is the person's view: the state plus person-only fields.
type Status struct {
	State
	PendingAttach []AttachRequest `json:"pending_attach"`
	AgentText     string          `json:"agent_text"`
	AgentActiveAt string          `json:"agent_active_at,omitempty"`
	// WeakAgents counts connected agents whose assurance is weak; the
	// status line warns about them. WeakUntrustedBinary and
	// WeakNoLandlock count the ones among them that cotty agent started
	// (proto.WeakUntrustedBinary, proto.WeakNoLandlock); the rest were not
	// started with cotty agent (or their confinement could not be
	// verified).
	WeakAgents          int `json:"weak_agents"`
	WeakUntrustedBinary int `json:"weak_untrusted_binary,omitempty"`
	WeakNoLandlock      int `json:"weak_no_landlock,omitempty"`
	// RefusedAgents counts agent connections refused by
	// --require-confined since the session started.
	RefusedAgents int `json:"refused_agents"`
	// HistoryCovered is true, while private mode is on, when the
	// foreground job is the session's shell running cotty's shell
	// integration, which keeps command lines typed in private mode out of
	// its history. False otherwise: the status line then says that
	// history is not covered.
	HistoryCovered bool `json:"history_covered"`
	// AgentLabel names the agent that typed AgentText ("claude 4242": the
	// command `cotty agent` started and the pid of its init stage; for an
	// agent not started by `cotty agent`, the name of the process that
	// started its MCP server, which that process chose itself).
	AgentLabel string `json:"agent_label,omitempty"`
	// KeyPending names a key sequence the person started at the shell's
	// line editor that still waits for its next key ("Esc", "C-x"): agent
	// input is refused (key_pending) until the person finishes it.
	KeyPending string `json:"key_pending,omitempty"`
	// HostsAgent is true while the session's terminal hosts an agent;
	// agents cannot reach the session then.
	HostsAgent bool `json:"hosts_agent,omitempty"`
	// IdleAgents counts the agents bound to this session that may connect
	// but are not connected now (Info.IdleAgents); the status line shows
	// them with the connected ones.
	IdleAgents int `json:"idle_agents,omitempty"`
}

// Cursor is a screen cursor.
type Cursor struct {
	Row     int  `json:"row"`
	Col     int  `json:"col"`
	Visible bool `json:"visible"`
}

// Screen is the screen result.
type Screen struct {
	Rows        []string `json:"rows"`
	Wrapped     []bool   `json:"wrapped"`
	Cursor      Cursor   `json:"cursor"`
	RowsN       int      `json:"rows_n"`
	Cols        int      `json:"cols"`
	AltScreen   bool     `json:"alt_screen"`
	Context     []string `json:"context"`
	CursorSince int64    `json:"cursor_since"`
	State       State    `json:"state"`
}

// Since is the since result.
type Since struct {
	Lines     []string `json:"lines"`
	Wrapped   []bool   `json:"wrapped"`
	Cursor    int64    `json:"cursor"`
	First     int64    `json:"first"`
	Truncated bool     `json:"truncated"`
}

// Sent is the result of type and keys.
type Sent struct {
	Sent      int  `json:"sent"`
	HeldEnter bool `json:"held_enter"`
	// OutputSeq is the output counter agents see (WaitResult.OutputSeq)
	// right before the input was written.
	OutputSeq int64 `json:"output_seq"`
}

// WaitArgs are the wait args.
type WaitArgs struct {
	For       string `json:"for"`
	TimeoutMS int64  `json:"timeout_ms,omitempty"`
	IdleMS    int64  `json:"idle_ms,omitempty"`
	Pattern   string `json:"pattern,omitempty"`
}

// WaitResult is the wait result.
type WaitResult struct {
	Matched bool   `json:"matched"`
	Reason  string `json:"reason"`
	Match   string `json:"match,omitempty"`
	State   State  `json:"state"`
	// OutputSeq counts the output agents may see; it moves when an
	// output event would be sent, never while private mode or secret
	// input is on.
	OutputSeq int64 `json:"output_seq"`
}

// Wait conditions.
const (
	WaitIdle         = "idle"
	WaitPrompt       = "prompt"
	WaitRegex        = "regex"
	WaitChange       = "change"
	WaitSecretEnded  = "secret_ended"
	WaitConfirmation = "confirmation"
)
