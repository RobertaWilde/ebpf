package ebpf

import "fmt"

// ReturnAction describes the effect that a constant hook return value has on
// the event the program was invoked for.
//
// The raw integer returned in R0 only carries meaning in the context of the
// hook the program is attached to. The same value can allow an event for one
// [ProgramType] and reject it for another.
type ReturnAction uint8

const (
	// ReturnActionUnspecified is returned for values whose effect cannot be
	// described by one of the other actions, or for hook types whose return
	// value semantics are not modeled by the library.
	ReturnActionUnspecified ReturnAction = iota
	// ReturnActionContinue lets the event pass to the next program or the
	// kernel's default handling.
	ReturnActionContinue
	// ReturnActionAllow explicitly allows the event to proceed.
	ReturnActionAllow
	// ReturnActionDeny rejects the event. The exact form of the rejection
	// (drop, EPERM, ...) depends on the hook.
	ReturnActionDeny
	// ReturnActionRedirect steers the event towards a different destination
	// (a network device, socket, ...).
	ReturnActionRedirect
	// ReturnActionReturnOther covers enumerated values whose effect is
	// defined by the hook but does not fit the categories above, e.g. the
	// scheduler classifier's TC_ACT_* codes.
	ReturnActionReturnOther
)

func (a ReturnAction) String() string {
	switch a {
	case ReturnActionContinue:
		return "continue"
	case ReturnActionAllow:
		return "allow"
	case ReturnActionDeny:
		return "deny"
	case ReturnActionRedirect:
		return "redirect"
	case ReturnActionReturnOther:
		return "other"
	default:
		return "unspecified"
	}
}

// HookReturnSpec describes the legal return values of a hook, i.e. the
// combination of a [ProgramType] and optionally an [AttachType].
type HookReturnSpec struct {
	Type       ProgramType
	AttachType AttachType

	// Values maps every statically known legal R0 value to its semantic
	// action. It is never empty for a modeled hook.
	Values map[int64]ReturnAction
}

// hookReturnSpecs is the "program - hook type - legal return set" table.
//
// Each entry lists the values the kernel documents as legal for the hook and
// maps them to the action they trigger. Hooks whose return values are
// unconstrained (lengths, status codes consumed by helpers, ...) list the
// values that still carry a named meaning, typically zero. Return values that
// cannot be resolved to a constant at load time are not represented here:
// they cannot be proven illegal from userspace, so the kernel verifier stays
// the source of truth for their run-time bounds.
var hookReturnSpecs = []HookReturnSpec{
	// Socket filters return the number of bytes pushed via bpf_skb_*
	// helpers, an arbitrary 32-bit quantity.
	{Type: SocketFilter, Values: map[int64]ReturnAction{0: ReturnActionDeny}},

	// include/uapi/linux/bpf.h: XDP_ABORTED, XDP_DROP, XDP_PASS,
	// XDP_TX, XDP_REDIRECT.
	{
		Type: XDP,
		Values: map[int64]ReturnAction{
			0: ReturnActionDeny,     // XDP_ABORTED
			1: ReturnActionDeny,     // XDP_DROP
			2: ReturnActionAllow,    // XDP_PASS
			3: ReturnActionRedirect, // XDP_TX
			4: ReturnActionRedirect, // XDP_REDIRECT
		},
	},

	// include/uapi/linux/pkt_cls.h: TC_ACT_*.
	{
		Type: SchedCLS,
		Values: map[int64]ReturnAction{
			0: ReturnActionContinue,    // TC_ACT_OK
			1: ReturnActionAllow,       // TC_ACT_RECLASSIFY
			2: ReturnActionDeny,        // TC_ACT_SHOT
			3: ReturnActionReturnOther, // TC_ACT_PIPE
			4: ReturnActionRedirect,    // TC_ACT_REDIRECT
			5: ReturnActionReturnOther, // TC_ACT_TRAP
			6: ReturnActionDeny,        // TC_ACT_DROP
			7: ReturnActionReturnOther, // TC_ACT_JUMP
		},
	},

	// TC actions used as BPF_PROG_TYPE_SCHED_ACT program return values.
	{
		Type: SchedACT,
		Values: map[int64]ReturnAction{
			0: ReturnActionContinue,    // TC_ACT_OK
			1: ReturnActionAllow,       // TC_ACT_RECLASSIFY
			2: ReturnActionDeny,        // TC_ACT_SHOT
			3: ReturnActionReturnOther, // TC_ACT_PIPE
			4: ReturnActionRedirect,    // TC_ACT_REDIRECT
		},
	},

	// cgroup skb and cgroup sock hooks: 0 denies, 1 allows.
	{Type: CGroupSKB, Values: map[int64]ReturnAction{0: ReturnActionDeny, 1: ReturnActionAllow}},
	{Type: CGroupSock, Values: map[int64]ReturnAction{0: ReturnActionDeny, 1: ReturnActionAllow}},
	{Type: CGroupDevice, Values: map[int64]ReturnAction{0: ReturnActionDeny, 1: ReturnActionAllow}},
	{Type: CGroupSockAddr, Values: map[int64]ReturnAction{0: ReturnActionDeny, 1: ReturnActionAllow}},
	{Type: CGroupSysctl, Values: map[int64]ReturnAction{0: ReturnActionDeny, 1: ReturnActionAllow}},
	{Type: CGroupSockopt, Values: map[int64]ReturnAction{0: ReturnActionDeny, 1: ReturnActionAllow}},

	// 0 lets the socket layer continue, SK_PASS (1) accepts, SK_DROP (2)
	// rejects.
	{
		Type: SkSKB,
		Values: map[int64]ReturnAction{
			0: ReturnActionContinue,
			1: ReturnActionAllow,
			2: ReturnActionDeny,
		},
	},
	{
		Type: SkMsg,
		Values: map[int64]ReturnAction{
			0: ReturnActionContinue,
			1: ReturnActionAllow,
			2: ReturnActionDeny,
		},
	},

	// bpf_sk_lookup: SK_DROP (0) rejects, SK_PASS (1) accepts.
	{Type: SkLookup, Values: map[int64]ReturnAction{0: ReturnActionDeny, 1: ReturnActionAllow}},

	// Socket selection: 0 falls back to normal selection, 1 uses the
	// selected socket.
	{Type: SkReuseport, Values: map[int64]ReturnAction{0: ReturnActionDeny, 1: ReturnActionAllow}},

	// Flow dissector: 0 dissects via the kernel, 1 declares the packet
	// already dissected, larger values force a drop.
	{Type: FlowDissector, Values: map[int64]ReturnAction{0: ReturnActionAllow, 1: ReturnActionAllow}},

	// NF_DROP (0), NF_ACCEPT (1), NF_STOLEN (2), NF_QUEUE (3).
	{
		Type: Netfilter,
		Values: map[int64]ReturnAction{
			0: ReturnActionDeny,
			1: ReturnActionAllow,
			2: ReturnActionReturnOther,
			3: ReturnActionReturnOther,
		},
	},

	// LSM and other BPF_MODIFY_RETURN style hooks: 0 allows, non-zero
	// (conventionally -EPERM, represented as 1) denies.
	{Type: LSM, Values: map[int64]ReturnAction{0: ReturnActionAllow, 1: ReturnActionDeny}},

	// The following hooks either return an unconstrained integer (lengths,
	// status codes consumed by helpers) or have no ABI-stable value set.
	// They are listed explicitly so that callers can distinguish "modeled
	// with unconstrained values" from "unknown hook type".
	{Type: Kprobe, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: TracePoint, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: PerfEvent, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: RawTracepoint, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: RawTracepointWritable, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: Tracing, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: Extension, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: StructOps, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: Syscall, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: SockOps, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: LircMode2, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: LWTIn, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: LWTOut, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: LWTXmit, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
	{Type: LWTSeg6Local, Values: map[int64]ReturnAction{0: ReturnActionContinue}},
}

var hookReturnSpecByType = func() map[ProgramType]HookReturnSpec {
	m := make(map[ProgramType]HookReturnSpec, len(hookReturnSpecs))
	for _, spec := range hookReturnSpecs {
		if _, ok := m[spec.Type]; ok {
			panic(fmt.Sprintf("duplicate hook return spec for program type %d", spec.Type))
		}
		m[spec.Type] = spec
	}
	return m
}()

// HookReturnSpecFor returns the legal return value set for the hook the
// program attaches to, or nil if the library does not model its return
// semantics.
//
// attachType is currently reserved for hooks whose legal values differ between
// attach points; all modeled hooks are keyed by their [ProgramType] today.
func HookReturnSpecFor(typ ProgramType, attachType AttachType) *HookReturnSpec {
	spec, ok := hookReturnSpecByType[typ]
	if !ok {
		return nil
	}
	spec.Values = cloneReturnValues(spec.Values)
	return &spec
}

func cloneReturnValues(in map[int64]ReturnAction) map[int64]ReturnAction {
	out := make(map[int64]ReturnAction, len(in))
	for value, action := range in {
		out[value] = action
	}
	return out
}
