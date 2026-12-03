package ebpf

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/internal/unix"
	"github.com/go-quicktest/qt"
)

type fakeKernel struct {
	v2, v3, v4 bool
	maps       map[MapType]bool
	helpers    map[asm.BuiltinFunc]bool
}

func (fk fakeKernel) install(t *testing.T) {
	t.Helper()

	old := compatProbes
	t.Cleanup(func() { compatProbes = old })

	compatProbes = compatibilityProbes{
		programType: func(ProgramType) error { return nil },
		mapType: func(mt MapType) error {
			if fk.maps[mt] {
				return nil
			}
			return ErrNotSupported
		},
		helper: func(_ ProgramType, helper asm.BuiltinFunc) error {
			if fk.helpers[helper] {
				return nil
			}
			return ErrNotSupported
		},
		v2: func() error { return featureResult(fk.v2) },
		v3: func() error { return featureResult(fk.v3) },
		v4: func() error { return featureResult(fk.v4) },
	}
}

func featureResult(ok bool) error {
	if ok {
		return nil
	}
	return ErrNotSupported
}

func TestProgramCompatibilityAcrossKernelFeatures(t *testing.T) {
	tests := []struct {
		name         string
		kernel       fakeKernel
		instructions asm.Instructions
		wantFeature  string
		wantInsn     int
	}{
		{
			name:   "v3 unavailable",
			kernel: fakeKernel{v2: true},
			instructions: asm.Instructions{
				asm.Mov.Imm(asm.R0, 0),
				asm.JEq.Reg32(asm.R0, asm.R1, ""),
				asm.Return(),
			},
			wantFeature: "v3 ISA",
			wantInsn:    1,
		},
		{
			name:   "v4 unavailable",
			kernel: fakeKernel{v2: true, v3: true},
			instructions: asm.Instructions{
				asm.Mov.Imm(asm.R0, 0),
				asm.MovSX8.Reg(asm.R0, asm.R1),
				asm.Return(),
			},
			wantFeature: "v4 ISA",
			wantInsn:    1,
		},
		{
			name:   "all available",
			kernel: fakeKernel{v2: true, v3: true, v4: true},
			instructions: asm.Instructions{
				asm.Mov.Imm(asm.R0, 0),
				asm.MovSX8.Reg(asm.R0, asm.R1),
				asm.JEq.Reg32(asm.R0, asm.R1, ""),
				asm.Return(),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.kernel.install(t)

			compat, err := (&ProgramSpec{
				Type:         SocketFilter,
				Instructions: test.instructions,
			}).Compatibility()
			qt.Assert(t, qt.IsNil(err))

			if test.wantFeature == "" {
				qt.Assert(t, qt.IsTrue(compat.Compatible()))
				qt.Assert(t, qt.IsNil(compat.Err()))
				return
			}

			qt.Assert(t, qt.HasLen(compat.Issues, 1))
			issue := compat.Issues[0]
			qt.Assert(t, qt.Equals(issue.Name, test.wantFeature))
			qt.Assert(t, qt.Equals(issue.Instruction, test.wantInsn))
			qt.Assert(t, qt.ErrorIs(compat.Err(), ErrProgIncompatible))
			qt.Assert(t, qt.StringContains(compat.Err().Error(), test.wantFeature))
			qt.Assert(t, qt.IsFalse(compat.FallbackPossible))
		})
	}
}

func TestProgramCompatibilityMapAndHelper(t *testing.T) {
	fakeKernel{
		maps:    map[MapType]bool{Hash: true},
		helpers: map[asm.BuiltinFunc]bool{asm.FnProbeRead: true},
	}.install(t)

	spec := &ProgramSpec{
		Type: SocketFilter,
		Instructions: asm.Instructions{
			asm.FnProbeReadKernel.Call(),
			asm.Return(),
		},
	}
	compat, err := spec.Compatibility()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(compat.Issues, 1))

	issue := compat.Issues[0]
	qt.Assert(t, qt.Equals(issue.Kind, ProgramIncompatibleHelper))
	qt.Assert(t, qt.Equals(issue.Name, "FnProbeReadKernel"))
	qt.Assert(t, qt.Equals(issue.Instruction, 0))
	qt.Assert(t, qt.IsTrue(compat.FallbackPossible))
	qt.Assert(t, qt.StringContains(compat.FallbackReason, "FnProbeRead"))

	collection := &CollectionSpec{
		Maps: map[string]*MapSpec{
			"arena": {Type: Arena},
		},
	}
	compat, err = collection.Compatibility()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(compat.Issues, 1))
	qt.Assert(t, qt.Equals(compat.Issues[0].Kind, ProgramIncompatibleMap))
	qt.Assert(t, qt.Equals(compat.Issues[0].Object, "arena"))
	qt.Assert(t, qt.Equals(compat.Issues[0].Name, Arena.String()))
	qt.Assert(t, qt.StringContains(compat.Err().Error(), "Arena"))

	qt.Assert(t, qt.ErrorIs((&MapSpec{Name: "arena", Type: Arena}).CheckCompatibility(), ErrProgIncompatible))
}

func TestDiagnoseProgramLoadFailure(t *testing.T) {
	fakeKernel{
		helpers: map[asm.BuiltinFunc]bool{asm.FnProbeReadKernel: true, asm.FnProbeRead: true},
	}.install(t)

	spec := &ProgramSpec{
		Type: SocketFilter,
		Instructions: asm.Instructions{
			asm.FnProbeReadKernel.Call(),
			asm.Return(),
		},
	}
	compat := diagnoseProgramLoadFailure(spec, unix.EINVAL, []byte("invalid func unknown#113\n"))
	qt.Assert(t, qt.IsNotNil(compat))
	qt.Assert(t, qt.HasLen(compat.Issues, 1))
	qt.Assert(t, qt.Equals(compat.Issues[0].Name, "FnProbeReadKernel"))
	qt.Assert(t, qt.ErrorIs(compat.Err(), ErrProgIncompatible))
}

func TestProgramLoadErrorLocalizesIncompatibility(t *testing.T) {
	fakeKernel{
		helpers: map[asm.BuiltinFunc]bool{asm.FnProbeRead: true},
	}.install(t)

	spec := &ProgramSpec{
		Type: SocketFilter,
		Instructions: asm.Instructions{
			asm.FnProbeReadKernel.Call(),
			asm.Return(),
		},
	}
	err := programLoadError(unix.EINVAL, []byte("invalid func unknown#113\n"), spec)

	_, ok := err.(*VerifierError)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Assert(t, qt.ErrorIs(err, unix.EINVAL))
	qt.Assert(t, qt.ErrorIs(err, ErrProgIncompatible))
	qt.Assert(t, qt.StringContains(err.Error(), "FnProbeReadKernel"))
	qt.Assert(t, qt.StringContains(err.Error(), "instruction 0"))

	var compatErr *ProgramCompatibilityError
	qt.Assert(t, qt.ErrorAs(err, &compatErr))
	qt.Assert(t, qt.IsTrue(compatErr.FallbackPossible))
}

func TestCompatibilityDoesNotReportSupportedProgram(t *testing.T) {
	fakeKernel{v2: true, v3: true, v4: true}.install(t)

	spec := &ProgramSpec{
		Type: SocketFilter,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
	compat, err := spec.Compatibility()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(compat.Compatible()))
	qt.Assert(t, qt.IsNil(compat.Err()))
}

func TestCompatibilityNoFalsePositive(t *testing.T) {
	spec := &ProgramSpec{
		Type: SocketFilter,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
	compat, err := spec.Compatibility()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(compat.Compatible()))

	collection := &CollectionSpec{
		Maps: map[string]*MapSpec{
			"hash": {Type: Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		},
	}
	compat, err = collection.Compatibility()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(compat.Compatible()))
}

func TestProgramCompatibilityErrorString(t *testing.T) {
	compat := &ProgramCompatibility{
		Issues: []ProgramCompatibilityIssue{{
			Kind:        ProgramIncompatibleInstruction,
			Name:        "v4 ISA",
			Instruction: 3,
			Err:         errors.New("not supported"),
		}},
		FallbackReason: "instruction has no library fallback",
	}
	err := compat.Err()
	qt.Assert(t, qt.StringContains(err.Error(), "program is incompatible"))
	qt.Assert(t, qt.StringContains(err.Error(), "instruction 3"))
	qt.Assert(t, qt.StringContains(err.Error(), "fallback not possible"))
}
