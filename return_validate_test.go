package ebpf

import (
	"errors"
	"testing"
	"time"

	"github.com/go-quicktest/qt"

	"github.com/cilium/ebpf/asm"
)

func retProgram(typ ProgramType, insns asm.Instructions) *ProgramSpec {
	return &ProgramSpec{
		Name:         "test_ret",
		Type:         typ,
		Instructions: insns,
		License:      "MIT",
	}
}

func constantReturn(typ ProgramType, value int64) *ProgramSpec {
	return retProgram(typ, asm.Instructions{
		asm.LoadImm(asm.R0, value, asm.DWord),
		asm.Return(),
	})
}

func TestHookReturnTable(t *testing.T) {
	// Every modeled hook exposes a non-empty value set or accepts dynamic
	// values, and every mapped action is a known category.
	for _, spec := range hookReturnSpecs {
		qt.Assert(t, qt.IsTrue(len(spec.Values) > 0), qt.Commentf("program type %d", spec.Type))
		for value, action := range spec.Values {
			qt.Assert(t, qt.Not(qt.Equals(action, ReturnActionUnspecified)),
				qt.Commentf("program type %d value %d", spec.Type, value))
		}

		// The public lookup returns an independent copy of the value map.
		got := HookReturnSpecFor(spec.Type, AttachNone)
		qt.Assert(t, qt.IsNotNil(got))
		got.Values[1<<20] = ReturnActionDeny
		again := HookReturnSpecFor(spec.Type, AttachNone)
		_, ok := again.Values[1<<20]
		qt.Assert(t, qt.IsFalse(ok))
	}

	qt.Assert(t, qt.IsNil(HookReturnSpecFor(UnspecifiedProgram, AttachNone)))

	// The hook that motivated the check: cgroup hooks treat 0 as deny and 1
	// as allow, the inverse of an allow-by-default reading.
	cg := HookReturnSpecFor(CGroupSKB, AttachNone)
	qt.Assert(t, qt.Equals(cg.Values[0], ReturnActionDeny))
	qt.Assert(t, qt.Equals(cg.Values[1], ReturnActionAllow))
}

func TestValidateConstantReturns(t *testing.T) {
	// In-range values for fixed-set hooks are accepted.
	qt.Assert(t, qt.IsNil(validateHookReturnValues(constantReturn(XDP, 2))))      // XDP_PASS
	qt.Assert(t, qt.IsNil(validateHookReturnValues(constantReturn(SchedCLS, 2)))) // TC_ACT_SHOT
	qt.Assert(t, qt.IsNil(validateHookReturnValues(constantReturn(CGroupSKB, 1))))
	qt.Assert(t, qt.IsNil(validateHookReturnValues(constantReturn(LSM, 0))))

	// Out-of-range values are rejected for every fixed-set hook.
	for _, typ := range []ProgramType{XDP, SchedCLS, CGroupSKB, SkSKB, Netfilter, LSM, FlowDissector} {
		err := validateHookReturnValues(constantReturn(typ, 42))
		qt.Assert(t, qt.ErrorIs(err, ErrInvalidReturn), qt.Commentf("program type %d", typ))
	}

	// Negative values are never legal hook codes.
	err := validateHookReturnValues(constantReturn(XDP, -1))
	qt.Assert(t, qt.ErrorIs(err, ErrInvalidReturn))

	// A value legal for one hook is not automatically legal for another.
	// XDP_PASS (2) is not a cgroup verdict.
	err = validateHookReturnValues(constantReturn(CGroupSKB, 2))
	qt.Assert(t, qt.ErrorIs(err, ErrInvalidReturn))
}

func TestValidateBranchDependentReturn(t *testing.T) {
	// if r1 == 0 goto allow
	// r0 = 0 (deny)
	// goto out
	// allow: r0 = 1 (allow)
	// out: exit
	spec := retProgram(CGroupSKB, asm.Instructions{
		asm.JEq.Imm(asm.R1, 0, "allow"),
		asm.LoadImm(asm.R0, 0, asm.DWord),
		asm.Ja.Label("deny_exit"),
		asm.LoadImm(asm.R0, 1, asm.DWord).WithSymbol("allow"),
		asm.Return().WithSymbol("allow_exit"),
		asm.Return().WithSymbol("deny_exit"),
	})
	qt.Assert(t, qt.IsNil(validateHookReturnValues(spec)))

	// Same shape, but one branch returns an out-of-range verdict.
	bad := retProgram(CGroupSKB, asm.Instructions{
		asm.JEq.Imm(asm.R1, 0, "bad"),
		asm.LoadImm(asm.R0, 1, asm.DWord),
		asm.Ja.Label("good_exit"),
		asm.LoadImm(asm.R0, 99, asm.DWord).WithSymbol("bad"),
		asm.Return().WithSymbol("bad_exit"),
		asm.Return().WithSymbol("good_exit"),
	})
	err := validateHookReturnValues(bad)
	qt.Assert(t, qt.ErrorIs(err, ErrInvalidReturn))

	// A single exit whose R0 is computed through a phi node cannot be named
	// statically. The analysis leaves such values to the kernel verifier
	// rather than guessing, so the program is not rejected up front.
	phi := retProgram(CGroupSKB, asm.Instructions{
		asm.JEq.Imm(asm.R1, 0, "other"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Ja.Label("phi_exit"),
		asm.Mov.Imm(asm.R0, 99).WithSymbol("other"),
		asm.Return().WithSymbol("phi_exit"),
	})
	qt.Assert(t, qt.IsNil(validateHookReturnValues(phi)))

	// The same shape is of course fine for hooks with unconstrained returns.
	dynamic := retProgram(SocketFilter, asm.Instructions{
		asm.JEq.Imm(asm.R1, 0, "other"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Ja.Label("phi_exit"),
		asm.Mov.Imm(asm.R0, 99).WithSymbol("other"),
		asm.Return().WithSymbol("phi_exit"),
	})
	qt.Assert(t, qt.IsNil(validateHookReturnValues(dynamic)))
}

func TestValidateDynamicReturn(t *testing.T) {
	// r0 = *(u32 *)(r10 - 4): a value loaded from the stack has no static
	// name. It cannot be proven illegal, so it is accepted and left to the
	// kernel verifier regardless of the hook.
	stackLoad := func(typ ProgramType) *ProgramSpec {
		return retProgram(typ, asm.Instructions{
			asm.LoadMem(asm.R0, asm.R10, -4, asm.Word),
			asm.Return(),
		})
	}

	qt.Assert(t, qt.IsNil(validateHookReturnValues(stackLoad(XDP))))
	qt.Assert(t, qt.IsNil(validateHookReturnValues(stackLoad(SocketFilter))))

	// Helper results are equally unknowable.
	helper := retProgram(XDP, asm.Instructions{
		asm.FnGetSmpProcessorId.Call(),
		asm.Return(),
	})
	qt.Assert(t, qt.IsNil(validateHookReturnValues(helper)))
}

func TestValidateBPF2BPFCall(t *testing.T) {
	// The main program returns whatever a subprogram returns. The subprogram
	// returns a constant out of the hook's range, so the program is rejected.
	spec := retProgram(XDP, asm.Instructions{
		asm.Call.Label("bad_verdict"),
		asm.Return(),
		asm.LoadImm(asm.R0, 42, asm.DWord).WithSymbol("bad_verdict"),
		asm.Return(),
	})

	err := validateHookReturnValues(spec)
	qt.Assert(t, qt.ErrorIs(err, ErrInvalidReturn))

	// In-range callee verdict passes.
	spec.Instructions[2] = asm.LoadImm(asm.R0, 2, asm.DWord).WithSymbol("bad_verdict")
	qt.Assert(t, qt.IsNil(validateHookReturnValues(spec)))
}

func TestValidateUnknownHook(t *testing.T) {
	// Unmodeled hooks are left to the kernel verifier.
	spec := constantReturn(UnspecifiedProgram+999, 1<<30)
	qt.Assert(t, qt.IsNil(validateHookReturnValues(spec)))
}

func TestValidateLoopConverges(t *testing.T) {
	// r6 = 0
	// loop:
	//   r6 += 1
	//   if r6 < 10 goto loop
	//   r0 = 2
	//   exit
	//
	// The back edge forces a fixpoint; r6 becomes unknown after the join,
	// but the constant verdict in r0 must still be recognized as legal.
	spec := retProgram(XDP, asm.Instructions{
		asm.Mov.Imm(asm.R6, 0).WithSymbol("loop"),
		asm.Add.Imm(asm.R6, 1),
		asm.JLT.Imm(asm.R6, 10, "loop"),
		asm.LoadImm(asm.R0, 2, asm.DWord),
		asm.Return(),
	})
	qt.Assert(t, qt.IsNil(validateHookReturnValues(spec)))

	// Same loop, but the constant verdict is out of range.
	spec.Instructions[3] = asm.LoadImm(asm.R0, 99, asm.DWord)
	qt.Assert(t, qt.ErrorIs(validateHookReturnValues(spec), ErrInvalidReturn))
}

func TestNewProgramRejectsInvalidReturn(t *testing.T) {
	spec := constantReturn(XDP, 99)

	_, err := NewProgram(spec)
	qt.Assert(t, qt.ErrorIs(err, ErrInvalidReturn))

	// The check can be disabled for callers that know better. The load then
	// proceeds to the kernel (or fails later without the return error).
	_, err = NewProgramWithOptions(spec, ProgramOptions{DisableReturnValidation: true})
	qt.Assert(t, qt.IsFalse(errors.Is(err, ErrInvalidReturn)))
}

func TestValidateHotReplacement(t *testing.T) {
	// A replacement program is loaded through the same entry point as the
	// original, so it goes through the same check. An invalid verdict can
	// therefore never be hot-swapped into a running hook.
	current := constantReturn(XDP, 2)
	replacement := constantReturn(XDP, 99)

	qt.Assert(t, qt.IsNil(validateHookReturnValues(current)))

	err := validateHookReturnValues(replacement)
	qt.Assert(t, qt.ErrorIs(err, ErrInvalidReturn))

	// The replacement only becomes loadable once its verdict is legal, e.g.
	// after the author fixes the allow/deny mix-up.
	replacement.Instructions[0] = asm.LoadImm(asm.R0, 1, asm.DWord)
	qt.Assert(t, qt.IsNil(validateHookReturnValues(replacement)))
}

func TestValidateReturnThroughput(t *testing.T) {
	// Budget: 1000 programs in under 200 ms, i.e. 0.2 ms per program.
	const count = 1000

	specs := make([]*ProgramSpec, count)
	for i := range specs {
		specs[i] = retProgram(CGroupSKB, asm.Instructions{
			asm.JEq.Imm(asm.R1, 0, "allow"),
			asm.LoadImm(asm.R0, 0, asm.DWord),
			asm.Ja.Label("deny_exit"),
			asm.LoadImm(asm.R0, 1, asm.DWord).WithSymbol("allow"),
			asm.Return().WithSymbol("allow_exit"),
			asm.Return().WithSymbol("deny_exit"),
		})
	}

	start := time.Now()
	for _, spec := range specs {
		if err := validateHookReturnValues(spec); err != nil {
			t.Fatal(err)
		}
	}

	elapsed := time.Since(start)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("validating %d programs took %s, budget 200ms", count, elapsed)
	}
}

func BenchmarkValidateHookReturnValues(b *testing.B) {
	spec := retProgram(CGroupSKB, asm.Instructions{
		asm.JEq.Imm(asm.R1, 0, "allow"),
		asm.LoadImm(asm.R0, 0, asm.DWord),
		asm.Ja.Label("deny_exit"),
		asm.LoadImm(asm.R0, 1, asm.DWord).WithSymbol("allow"),
		asm.Return().WithSymbol("allow_exit"),
		asm.Return().WithSymbol("deny_exit"),
	})

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := validateHookReturnValues(spec); err != nil {
			b.Fatal(err)
		}
	}
}
