package ebpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf/asm"
)

// ErrInvalidReturn is returned when a program's return value cannot be
// reconciled with the legal return set of its hook.
//
// It wraps a detailed error naming the offending instruction, the observed
// value and the legal values.
var ErrInvalidReturn = errors.New("invalid hook return value")

// validateHookReturnValues checks every exit path of the program against the
// legal return values of the hook identified by spec.Type/spec.AttachType.
//
// The analysis is a forward abstract interpretation over a per-register
// domain ("known constant" vs "unknown"). BPF-to-BPF functions are summarized
// first; each call site then interprets the summary instead of inlining the
// callee. The work list converges in a small, bounded number of iterations,
// keeping the cost linear in the number of instructions for typical programs.
//
// Hooks for which the library has no return model are skipped: the kernel
// verifier remains the source of truth for those.
func validateHookReturnValues(spec *ProgramSpec) error {
	hook := HookReturnSpecFor(spec.Type, spec.AttachType)
	if hook == nil || len(spec.Instructions) == 0 {
		return nil
	}

	insns := spec.Instructions
	symbols, err := insns.SymbolOffsets()
	if err != nil {
		return err
	}
	rawToIndex := rawIndexMap(insns)

	// Summarize every BPF-to-BPF function by the R0 values it can return.
	entries := functionEntries(insns)
	summaries := make(map[int]returnSummary, len(entries))
	for _, entry := range entries {
		summaries[entry] = analyzeFunction(insns, symbols, rawToIndex, entry, summaries)
	}

	// The main program starts at index 0.
	main := analyzeFunction(insns, symbols, rawToIndex, 0, summaries)

	var errs []error
	for _, exit := range main.exits {
		if err := checkReturnValue(hook, insns, exit, main.values[exit]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// returnSummary describes what a function can leave in R0 at each of its exit
// instructions.
type returnSummary struct {
	// exits lists the slice indices of the function's exit instructions.
	exits []int
	// values maps each exit index to the abstract R0 observed there.
	values map[int]regValue
}

// regValue is the abstract value of a register: either a known constant or
// top (unknown).
type regValue struct {
	value int64
	known bool
}

// maxAnalysisSteps bounds the work list exploration per function. The lattice
// height per register is two, so the number of state changes is bounded by
// twice the register count times the instruction count; this leaves ample
// headroom for pathological inputs.
const maxAnalysisSteps = 1_000_000

func unknownReg() regValue { return regValue{} }

func knownReg(value int64) regValue { return regValue{value: value, known: true} }

// functionEntries returns the slice indices at which BPF-to-BPF functions
// begin. The main program at index 0 is not included.
func functionEntries(insns asm.Instructions) []int {
	var entries []int
	for i, ins := range insns {
		if i > 0 && ins.Symbol() != "" {
			entries = append(entries, i)
		}
	}
	return entries
}

// analyzeFunction runs the abstract interpreter from entry until fixpoint.
//
// summaries provides R0 results of callees analyzed earlier. A callee that
// has not been summarized yet contributes an unknown R0, which is always a
// sound result for the exit check.
func analyzeFunction(insns asm.Instructions, symbols map[string]int, rawToIndex map[asm.RawInstructionOffset]int, entry int, summaries map[int]returnSummary) returnSummary {
	recorded := make([][]regValue, len(insns))
	exitValues := make(map[int]regValue)

	initial := make([]regValue, 11)
	for i := range initial {
		initial[i] = unknownReg()
	}

	work := []workItem{{index: entry, state: initial}}
	steps := 0
	for len(work) > 0 {
		if steps >= maxAnalysisSteps {
			// Defensive bound: the per-register lattice has finite height,
			// so real programs converge well before this. Stop here and
			// return whatever was collected rather than blocking the load.
			break
		}
		steps++

		item := work[len(work)-1]
		work = work[:len(work)-1]

		index := item.index
		if index >= len(insns) {
			continue
		}

		joined := joinState(recorded[index], item.state)
		if joined == nil {
			continue
		}
		recorded[index] = joined
		// Detach from the recorded snapshot: transfer mutates the state in
		// place while the recorded entry must stay stable for later joins.
		state := cloneRegs(joined)

		ins := insns[index]
		jop := ins.OpCode.JumpOp()

		switch {
		case jop == asm.Exit:
			// A function reachable through several paths merges R0 at the
			// shared exit. Unknown wins over a constant once a path fails to
			// name the value, since the merged result is no longer constant.
			prev, ok := exitValues[index]
			if !ok {
				exitValues[index] = state[asm.R0]
			} else {
				exitValues[index] = joinExitReg(prev, state[asm.R0])
			}
			continue

		case jop == asm.Call:
			if ins.IsFunctionCall() {
				if target, ok := callTarget(ins, symbols); ok {
					if summary, ok := summaries[target]; ok {
						state[asm.R0] = summaryR0(summary)
					} else {
						state[asm.R0] = unknownReg()
					}
				} else {
					state[asm.R0] = unknownReg()
				}
			} else {
				// Helper and kfunc calls return values the analysis cannot
				// name.
				state[asm.R0] = unknownReg()
			}
		}

		transfer(&state, ins)

		for _, target := range successorIndices(ins, index, insns, symbols, rawToIndex) {
			work = append(work, workItem{index: target, state: cloneRegs(state)})
		}
	}

	exits := make([]int, 0, len(exitValues))
	for index := range exitValues {
		exits = append(exits, index)
	}
	return returnSummary{exits: exits, values: exitValues}
}

// summaryR0 joins all exit values of a function into a single abstract R0.
func summaryR0(summary returnSummary) regValue {
	var result regValue
	first := true
	for _, value := range summary.values {
		if first {
			result = value
			first = false
			continue
		}
		result = joinReg(result, value)
	}
	return result
}

type workItem struct {
	index int
	state []regValue
}

// joinState joins an incoming state with the state already recorded for an
// instruction. It returns the joined state, or nil when the join does not
// change the recorded state, signalling that no further exploration is needed.
func joinState(recorded, incoming []regValue) []regValue {
	if recorded == nil {
		// Keep ownership of the incoming state with the caller: the work
		// list reuses it while propagating successors.
		return cloneRegs(incoming)
	}

	changed := false
	joined := make([]regValue, len(recorded))
	for i := range recorded {
		result := joinReg(recorded[i], incoming[i])
		joined[i] = result
		if result.known != recorded[i].known || result.value != recorded[i].value {
			changed = true
		}
	}

	if !changed {
		return nil
	}
	return joined
}

func joinReg(a, b regValue) regValue {
	switch {
	case !a.known:
		return b
	case !b.known:
		return a
	case a.value == b.value:
		return a
	default:
		return unknownReg()
	}
}

// joinExitReg merges R0 states observed at the same exit on different paths.
// Unlike joinReg, an unknown operand makes the whole result unknown: the
// exit's value cannot be proven constant across all paths.
func joinExitReg(a, b regValue) regValue {
	if !a.known || !b.known {
		return unknownReg()
	}
	if a.value == b.value {
		return a
	}
	return unknownReg()
}

func cloneRegs(state []regValue) []regValue {
	clone := make([]regValue, len(state))
	copy(clone, state)
	return clone
}

// transfer applies the abstract semantics of a single instruction to the
// register state. Only R0 values that can be proven constant matter for the
// analysis, so anything not precisely tracked degenerates to unknown.
func transfer(state *[]regValue, ins asm.Instruction) {
	regs := *state

	switch {
	case ins.OpCode.Class().IsJump():
		// Handled by the interpreter; calls already wrote their summary into R0.
		return

	case ins.IsConstantLoad(asm.DWord):
		regs[ins.Dst] = knownReg(ins.Constant)

	case ins.OpCode.Class().IsALU():
		transferALU(regs, ins)

	case ins.OpCode.Class() == asm.LdXClass:
		// Loads from memory (maps, packet, stack, ...) have no statically
		// known value.
		regs[ins.Dst] = unknownReg()
	}
}

func transferALU(regs []regValue, ins asm.Instruction) {
	op := ins.OpCode.ALUOp()
	if op == asm.Mov && ins.OpCode.Source() == asm.ImmSource {
		if ins.OpCode.Class() == asm.ALUClass {
			// 32-bit moves zero-extend the immediate.
			regs[ins.Dst] = knownReg(int64(uint64(uint32(ins.Constant))))
		} else {
			regs[ins.Dst] = knownReg(ins.Constant)
		}
		return
	}

	if ins.OpCode.Source() != asm.ImmSource {
		regs[ins.Dst] = unknownReg()
		return
	}

	dst, known := regs[ins.Dst].value, regs[ins.Dst].known
	if !known {
		regs[ins.Dst] = unknownReg()
		return
	}

	imm := int64(ins.Constant)
	var result int64
	switch op {
	case asm.Add:
		result = dst + imm
	case asm.Sub:
		result = dst - imm
	case asm.Or:
		result = dst | imm
	case asm.And:
		result = dst & imm
	case asm.Xor:
		result = dst ^ imm
	default:
		regs[ins.Dst] = unknownReg()
		return
	}

	if ins.OpCode.Class() == asm.ALUClass {
		result = int64(uint64(uint32(result)))
	}
	regs[ins.Dst] = knownReg(result)
}

func checkReturnValue(hook *HookReturnSpec, insns asm.Instructions, exitIndex int, r0 regValue) error {
	if !r0.known {
		// A value that cannot be named statically (map lookup, helper
		// result, phi node, ...) might still be within range at run time.
		// Rejecting it would break ordinary programs, so the kernel verifier
		// remains the backstop for the run-time bounds. The library only
		// rejects values it can prove illegal.
		return nil
	}

	if _, ok := hook.Values[r0.value]; ok {
		return nil
	}

	description := "value"
	if r0.value < 0 {
		description = "negative value"
	}
	return fmt.Errorf("instruction %d: %w: %s/%s: %s %d is not a legal return, legal values: %s",
		exitIndex, ErrInvalidReturn, hook.Type, hook.AttachType, description, r0.value, legalValues(hook))
}

func legalValues(hook *HookReturnSpec) string {
	var values []int64
	for value := range hook.Values {
		values = append(values, value)
	}
	for i := 0; i < len(values); i++ {
		for j := i + 1; j < len(values); j++ {
			if values[j] < values[i] {
				values[i], values[j] = values[j], values[i]
			}
		}
	}

	out := "{"
	for i, value := range values {
		if i > 0 {
			out += ", "
		}
		out += fmt.Sprintf("%d (%s)", value, hook.Values[value])
	}
	return out + "}"
}

// callTarget resolves a BPF-to-BPF call. It handles both streams whose call
// constant was already fixed up to a raw offset and DSL streams that still
// carry the callee's symbol name.
func callTarget(ins asm.Instruction, symbols map[string]int) (int, bool) {
	if ins.Constant >= 0 && ins.Reference() == "" {
		// Fixed-up calls encode a raw offset. ELF-derived programs still
		// carry the callee symbol in metadata at this stage, so this only
		// affects hand-crafted streams: without a reference name the callee
		// cannot be summarized and an unknown R0 is a sound result.
		return 0, false
	}
	target, ok := symbols[ins.Reference()]
	return target, ok
}

// successorIndices returns the slice indices of all instructions that may
// receive control after ins. Unresolved label references cause only the
// fall-through successor to be returned; the kernel load will reject such
// streams if the label is never fixed up.
func successorIndices(ins asm.Instruction, index int, insns asm.Instructions, symbols map[string]int, rawToIndex map[asm.RawInstructionOffset]int) []int {
	class := ins.OpCode.Class()
	if !class.IsJump() {
		return []int{fallThrough(insns, index, rawToIndex)}
	}

	jop := ins.OpCode.JumpOp()
	if jop == asm.Exit || jop == asm.Call {
		// Exit terminates the path; calls fall through after the interpreter
		// has written the callee summary into R0.
		if jop == asm.Exit {
			return nil
		}
		return []int{fallThrough(insns, index, rawToIndex)}
	}

	if jop == asm.Ja {
		if ins.Reference() != "" {
			if target, ok := symbols[ins.Reference()]; ok {
				return []int{target}
			}
			return nil
		}
		if target, ok := rawTarget(ins, index, insns, rawToIndex); ok {
			return []int{target}
		}
		return nil
	}

	// Conditional jump: both the branch target and the fall-through are
	// possible.
	if ins.Reference() != "" {
		if target, ok := symbols[ins.Reference()]; ok {
			return []int{target, fallThrough(insns, index, rawToIndex)}
		}
		return []int{fallThrough(insns, index, rawToIndex)}
	}

	var targets []int
	if target, ok := rawTarget(ins, index, insns, rawToIndex); ok {
		targets = append(targets, target)
	}
	return append(targets, fallThrough(insns, index, rawToIndex))
}

// rawIndexMap maps raw instruction offsets to slice indices.
func rawIndexMap(insns asm.Instructions) map[asm.RawInstructionOffset]int {
	m := make(map[asm.RawInstructionOffset]int, len(insns))
	iter := insns.Iterate()
	for iter.Next() {
		m[iter.Offset] = iter.Index
	}
	return m
}

// fallThrough returns the slice index of the instruction directly following
// ins in raw layout.
func fallThrough(insns asm.Instructions, index int, rawToIndex map[asm.RawInstructionOffset]int) int {
	nextRaw := rawOffsetAt(insns, index) + insns[index].Width()
	target, ok := rawToIndex[nextRaw]
	if !ok {
		// Past the end of the stream. Return an out-of-range index; the
		// interpreter skips those.
		return len(insns)
	}
	return target
}

func rawTarget(ins asm.Instruction, index int, insns asm.Instructions, rawToIndex map[asm.RawInstructionOffset]int) (int, bool) {
	targetRaw := rawOffsetAt(insns, index) + asm.RawInstructionOffset(ins.Offset) + 1
	target, ok := rawToIndex[targetRaw]
	return target, ok
}

func rawOffsetAt(insns asm.Instructions, index int) asm.RawInstructionOffset {
	var offset asm.RawInstructionOffset
	for i := 0; i < index; i++ {
		offset += insns[i].Width()
	}
	return offset
}
