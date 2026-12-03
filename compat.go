package ebpf

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/internal"
	"github.com/cilium/ebpf/internal/linux"
	"github.com/cilium/ebpf/internal/platform"
	"github.com/cilium/ebpf/internal/sys"
	"github.com/cilium/ebpf/internal/unix"
)

// ProgramCompatibilityIssueKind describes which part of a ProgramSpec is
// incompatible with the running kernel.
type ProgramCompatibilityIssueKind uint8

const (
	// ProgramIncompatibleType indicates an unsupported program type.
	ProgramIncompatibleType ProgramCompatibilityIssueKind = iota
	// ProgramIncompatibleInstruction indicates an unsupported instruction or
	// instruction set feature.
	ProgramIncompatibleInstruction
	// ProgramIncompatibleMap indicates an unsupported map type.
	ProgramIncompatibleMap
	// ProgramIncompatibleHelper indicates an unavailable BPF helper.
	ProgramIncompatibleHelper
)

func (k ProgramCompatibilityIssueKind) String() string {
	switch k {
	case ProgramIncompatibleType:
		return "program type"
	case ProgramIncompatibleInstruction:
		return "instruction"
	case ProgramIncompatibleMap:
		return "map"
	case ProgramIncompatibleHelper:
		return "helper"
	default:
		return "unknown"
	}
}

// ProgramCompatibilityIssue describes one feature which prevents a program
// from loading on the running kernel.
type ProgramCompatibilityIssue struct {
	Kind ProgramCompatibilityIssueKind
	// Name identifies the incompatible feature, for example "v4 ISA",
	// "Arena", or "FnKtimeGetCoarseNs".
	Name string
	// Instruction is the index of the first offending instruction, or -1 if
	// the issue isn't tied to a specific instruction.
	Instruction int
	// Object names the map or program associated with the issue, if known.
	Object string
	// Err is the underlying feature probe error.
	Err error

	programType ProgramType
	helper      asm.BuiltinFunc
}

func (i ProgramCompatibilityIssue) Error() string {
	var b strings.Builder
	if i.Object != "" {
		fmt.Fprintf(&b, "%s %q: ", i.Kind, i.Object)
	} else {
		fmt.Fprintf(&b, "%s: ", i.Kind)
	}
	if i.Instruction >= 0 {
		fmt.Fprintf(&b, "instruction %d: ", i.Instruction)
	}
	fmt.Fprintf(&b, "%s", i.Name)
	if i.Err != nil {
		fmt.Fprintf(&b, ": %v", i.Err)
	}
	return b.String()
}

// Unwrap returns the underlying probe error.
func (i ProgramCompatibilityIssue) Unwrap() error {
	return i.Err
}

// ProgramCompatibility is the result of checking a ProgramSpec or
// CollectionSpec against the running kernel.
type ProgramCompatibility struct {
	// Issues contains every conclusively incompatible feature. It is empty if
	// the program can be loaded.
	Issues []ProgramCompatibilityIssue
	// FallbackPossible reports whether all issues can be handled by a library
	// fallback, such as rewriting bpf_probe_read_kernel to bpf_probe_read.
	FallbackPossible bool
	// FallbackReason explains the fallback decision.
	FallbackReason string
}

// Compatible reports whether no incompatibilities were found.
func (pc *ProgramCompatibility) Compatible() bool {
	return pc == nil || len(pc.Issues) == 0
}

// CanFallback reports whether all issues can be handled by a library fallback.
func (pc *ProgramCompatibility) CanFallback() bool {
	return pc != nil && pc.FallbackPossible
}

// Err returns a [ProgramCompatibilityError] if any issues were found.
func (pc *ProgramCompatibility) Err() error {
	if pc == nil || len(pc.Issues) == 0 {
		return nil
	}
	return &ProgramCompatibilityError{
		Issues:           pc.Issues,
		FallbackPossible: pc.FallbackPossible,
		FallbackReason:   pc.FallbackReason,
	}
}

// ProgramCompatibilityError lists features which are incompatible with the
// running kernel.
type ProgramCompatibilityError struct {
	Issues           []ProgramCompatibilityIssue
	FallbackPossible bool
	FallbackReason   string
}

func (e *ProgramCompatibilityError) Error() string {
	parts := make([]string, 0, len(e.Issues))
	for _, issue := range e.Issues {
		parts = append(parts, issue.Error())
	}

	msg := "program is incompatible: " + strings.Join(parts, "; ")
	if e.FallbackPossible {
		msg += " (fallback possible: " + e.FallbackReason + ")"
	} else if e.FallbackReason != "" {
		msg += " (fallback not possible: " + e.FallbackReason + ")"
	}
	return msg
}

// CanFallback reports whether the issues have a library fallback.
func (e *ProgramCompatibilityError) CanFallback() bool {
	return e.FallbackPossible
}

// Is makes errors.Is(err, ErrProgIncompatible) return true.
func (e *ProgramCompatibilityError) Is(target error) bool {
	return target == ErrProgIncompatible
}

// Unwrap returns the probe errors for all issues.
func (e *ProgramCompatibilityError) Unwrap() []error {
	errs := make([]error, 0, len(e.Issues))
	for _, issue := range e.Issues {
		if issue.Err != nil {
			errs = append(errs, issue.Err)
		}
	}
	return errs
}

// Compatibility checks the ProgramSpec against the running kernel without
// loading it. On Windows it reports no issues since kernel feature probes
// aren't available.
func (ps *ProgramSpec) Compatibility() (*ProgramCompatibility, error) {
	if ps == nil {
		return nil, errors.New("can't check a nil spec")
	}
	if platform.IsWindows {
		return &ProgramCompatibility{}, nil
	}

	issues := checkProgramCompatibility(ps, true)
	return newProgramCompatibility(issues, ps.Type), nil
}

// CheckCompatibility returns an error wrapping [ErrProgIncompatible] if the
// ProgramSpec uses features unavailable on the running kernel.
func (ps *ProgramSpec) CheckCompatibility() error {
	compat, err := ps.Compatibility()
	if err != nil {
		return err
	}
	return compat.Err()
}

// Compatibility checks all maps and programs in the CollectionSpec against
// the running kernel without loading them. On Windows it reports no issues
// since kernel feature probes aren't available.
func (cs *CollectionSpec) Compatibility() (*ProgramCompatibility, error) {
	if cs == nil {
		return nil, errors.New("can't check a nil spec")
	}
	if platform.IsWindows {
		return &ProgramCompatibility{}, nil
	}

	var issues []ProgramCompatibilityIssue
	for name, ms := range cs.Maps {
		issues = append(issues, checkMapCompatibility(name, ms)...)
	}
	for _, ps := range cs.Programs {
		issues = append(issues, checkProgramCompatibility(ps, false)...)
	}
	sortCompatibilityIssues(issues)
	return newProgramCompatibility(issues, UnspecifiedProgram), nil
}

// CheckCompatibility returns an error wrapping [ErrProgIncompatible] if any
// map or program in the CollectionSpec is unavailable on the running kernel.
func (cs *CollectionSpec) CheckCompatibility() error {
	compat, err := cs.Compatibility()
	if err != nil {
		return err
	}
	return compat.Err()
}

// Compatibility checks the MapSpec against the running kernel without
// creating the map.
func (ms *MapSpec) Compatibility() (*ProgramCompatibility, error) {
	if ms == nil {
		return nil, errors.New("can't check a nil spec")
	}
	if platform.IsWindows {
		return &ProgramCompatibility{}, nil
	}

	return newProgramCompatibility(checkMapCompatibility(ms.Name, ms), UnspecifiedProgram), nil
}

// CheckCompatibility returns an error wrapping [ErrProgIncompatible] if the
// map type is unavailable on the running kernel.
func (ms *MapSpec) CheckCompatibility() error {
	compat, err := ms.Compatibility()
	if err != nil {
		return err
	}
	return compat.Err()
}

func newProgramCompatibility(issues []ProgramCompatibilityIssue, programType ProgramType) *ProgramCompatibility {
	sortCompatibilityIssues(issues)

	compat := &ProgramCompatibility{Issues: issues}
	if len(issues) == 0 {
		compat.FallbackReason = "program is compatible with the running kernel"
		return compat
	}

	compat.FallbackPossible, compat.FallbackReason = fallbackPossible(issues, programType)
	return compat
}

func sortCompatibilityIssues(issues []ProgramCompatibilityIssue) {
	sort.Slice(issues, func(i, j int) bool {
		a, b := issues[i], issues[j]
		if a.Instruction >= 0 || b.Instruction >= 0 {
			if a.Instruction < 0 {
				return false
			}
			if b.Instruction < 0 {
				return true
			}
			if a.Instruction != b.Instruction {
				return a.Instruction < b.Instruction
			}
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Object != b.Object {
			return a.Object < b.Object
		}
		return a.Name < b.Name
	})
}

func checkProgramCompatibility(ps *ProgramSpec, checkMaps bool) []ProgramCompatibilityIssue {
	var issues []ProgramCompatibilityIssue

	if err := compatProbes.programType(ps.Type); errors.Is(err, ErrNotSupported) {
		issues = append(issues, ProgramCompatibilityIssue{
			Kind:        ProgramIncompatibleType,
			Name:        ps.Type.String(),
			Instruction: -1,
			Err:         incompatibleFeature(ps.Type.String(), programTypeVersion(ps.Type), err),
			programType: ps.Type,
		})
	}

	isaFeatures := make(map[string]bool)
	helpers := make(map[asm.BuiltinFunc]bool)
	for i, ins := range ps.Instructions {
		if feature, probe := instructionFeature(ins); feature != "" && !isaFeatures[feature] {
			isaFeatures[feature] = true
			if err := probe(); errors.Is(err, ErrNotSupported) {
				issues = append(issues, ProgramCompatibilityIssue{
					Kind:        ProgramIncompatibleInstruction,
					Name:        feature,
					Instruction: i,
					Err:         incompatibleFeature(feature, isaFeatureVersion(feature), err),
					programType: ps.Type,
				})
			}
		}

		if !ins.IsBuiltinCall() {
			continue
		}

		helper := asm.BuiltinFunc(ins.Constant)
		if helpers[helper] {
			continue
		}
		helpers[helper] = true
		if err := compatProbes.helper(ps.Type, helper); errors.Is(err, ErrNotSupported) {
			issues = append(issues, ProgramCompatibilityIssue{
				Kind:        ProgramIncompatibleHelper,
				Name:        helper.String(),
				Instruction: i,
				Err:         incompatibleFeature(fmt.Sprintf("helper %s for program type %s", helper, ps.Type), "", err),
				programType: ps.Type,
				helper:      helper,
			})
		}
	}

	if checkMaps {
		maps := make(map[MapType]bool)
		for i, ins := range ps.Instructions {
			m, ok := ins.Map().(*Map)
			if !ok || maps[m.Type()] {
				continue
			}
			maps[m.Type()] = true
			if err := compatProbes.mapType(m.Type()); errors.Is(err, ErrNotSupported) {
				issues = append(issues, ProgramCompatibilityIssue{
					Kind:        ProgramIncompatibleMap,
					Name:        m.Type().String(),
					Instruction: i,
					Err:         incompatibleFeature("map type "+m.Type().String(), mapTypeVersion(m.Type()), err),
					programType: ps.Type,
				})
			}
		}
	}

	return issues
}

func checkMapCompatibility(name string, ms *MapSpec) []ProgramCompatibilityIssue {
	if ms == nil {
		return nil
	}

	if err := compatProbes.mapType(ms.Type); !errors.Is(err, ErrNotSupported) {
		return nil
	}

	return []ProgramCompatibilityIssue{{
		Kind:        ProgramIncompatibleMap,
		Name:        ms.Type.String(),
		Instruction: -1,
		Object:      name,
		Err:         incompatibleFeature("map type "+ms.Type.String(), mapTypeVersion(ms.Type), nil),
	}}
}

func incompatibleFeature(name, version string, cause error) error {
	var ufe *internal.UnsupportedFeatureError
	if errors.As(cause, &ufe) {
		return ufe
	}

	var minVersion internal.Version
	if version != "" {
		minVersion, _ = internal.NewVersion(version)
	}
	return &internal.UnsupportedFeatureError{
		Name:           name,
		MinimumVersion: minVersion,
	}
}

func isaFeatureVersion(name string) string {
	switch name {
	case "v2 ISA":
		return "4.14"
	case "v3 ISA":
		return "5.1"
	case "v4 ISA":
		return "6.6"
	default:
		return ""
	}
}

func instructionFeature(ins asm.Instruction) (string, func() error) {
	op := ins.OpCode

	if op.Class() == asm.ALU64Class && op.ALUOp() == asm.Swap {
		return "v4 ISA", compatProbes.v4
	}

	switch op.ALUOp() {
	case asm.SDiv, asm.SMod, asm.MovSX8, asm.MovSX16, asm.MovSX32:
		return "v4 ISA", compatProbes.v4
	}

	if op.Class().IsLoad() && op.Mode() == asm.MemSXMode {
		return "v4 ISA", compatProbes.v4
	}

	if op.Class() == asm.Jump32Class {
		if op.JumpOp() == asm.Ja {
			return "v4 ISA", compatProbes.v4
		}
		return "v3 ISA", compatProbes.v3
	}

	if op.Class() == asm.JumpClass {
		switch op.JumpOp() {
		case asm.JLT, asm.JLE, asm.JSLT, asm.JSLE:
			return "v2 ISA", compatProbes.v2
		}
	}

	return "", nil
}

func fallbackPossible(issues []ProgramCompatibilityIssue, programType ProgramType) (bool, string) {
	var reasons []string
	for _, issue := range issues {
		if issue.Kind != ProgramIncompatibleHelper {
			return false, fmt.Sprintf("%s has no library fallback", issue.Kind)
		}

		fallback, ok := helperFallback(issue.helper)
		if !ok {
			return false, fmt.Sprintf("helper %s has no library fallback", issue.Name)
		}

		pt := issue.programType
		if pt == UnspecifiedProgram {
			pt = programType
		}
		if err := compatProbes.helper(pt, fallback); err != nil {
			return false, fmt.Sprintf("fallback helper %s is unavailable", fallback)
		}
		reasons = append(reasons, fmt.Sprintf("%s can be replaced with %s", issue.Name, fallback))
	}

	if len(reasons) == 0 {
		return false, "no fallback is needed"
	}
	return true, strings.Join(reasons, "; ")
}

func helperFallback(helper asm.BuiltinFunc) (asm.BuiltinFunc, bool) {
	fallback, ok := helperFallbacks[helper]
	return fallback, ok
}

var helperFallbacks = map[asm.BuiltinFunc]asm.BuiltinFunc{
	asm.FnProbeReadKernel:    asm.FnProbeRead,
	asm.FnProbeReadUser:      asm.FnProbeRead,
	asm.FnProbeReadKernelStr: asm.FnProbeReadStr,
	asm.FnProbeReadUserStr:   asm.FnProbeReadStr,
}

func diagnoseProgramLoadFailure(spec *ProgramSpec, err error, log []byte) *ProgramCompatibility {
	if platform.IsWindows || !errors.Is(err, unix.EINVAL) {
		return nil
	}

	var issues []ProgramCompatibilityIssue
	seenHelpers := make(map[asm.BuiltinFunc]bool)

	for _, helper := range helpersInVerifierLog(log) {
		seenHelpers[helper] = true
		issues = append(issues, helperCompatibilityIssue(spec, helper, -1))
	}

	for i, ins := range spec.Instructions {
		if !ins.IsBuiltinCall() {
			continue
		}

		helper := asm.BuiltinFunc(ins.Constant)
		if seenHelpers[helper] {
			continue
		}
		seenHelpers[helper] = true
		if err := compatProbes.helper(spec.Type, helper); errors.Is(err, ErrNotSupported) {
			issues = append(issues, helperCompatibilityIssue(spec, helper, i))
		}
	}

	issues = append(issues, checkInstructionFeatures(spec)...)
	issues = append(issues, checkProgramMaps(spec)...)

	if err := compatProbes.programType(spec.Type); errors.Is(err, ErrNotSupported) {
		issues = append(issues, ProgramCompatibilityIssue{
			Kind:        ProgramIncompatibleType,
			Name:        spec.Type.String(),
			Instruction: -1,
			Err:         incompatibleFeature(spec.Type.String(), programTypeVersion(spec.Type), err),
			programType: spec.Type,
		})
	}

	if len(issues) == 0 {
		return nil
	}
	return newProgramCompatibility(issues, spec.Type)
}

func helperCompatibilityIssue(spec *ProgramSpec, helper asm.BuiltinFunc, instruction int) ProgramCompatibilityIssue {
	if instruction < 0 {
		instruction = firstHelperInstruction(spec, helper)
	}
	return ProgramCompatibilityIssue{
		Kind:        ProgramIncompatibleHelper,
		Name:        helper.String(),
		Instruction: instruction,
		Err:         incompatibleFeature(fmt.Sprintf("helper %s for program type %s", helper, spec.Type), "", nil),
		programType: spec.Type,
		helper:      helper,
	}
}

func firstHelperInstruction(spec *ProgramSpec, helper asm.BuiltinFunc) int {
	for i, ins := range spec.Instructions {
		if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == helper {
			return i
		}
	}
	return -1
}

func checkInstructionFeatures(spec *ProgramSpec) []ProgramCompatibilityIssue {
	var issues []ProgramCompatibilityIssue
	seen := make(map[string]bool)
	for i, ins := range spec.Instructions {
		feature, probe := instructionFeature(ins)
		if feature == "" || seen[feature] {
			continue
		}
		seen[feature] = true
		if err := probe(); errors.Is(err, ErrNotSupported) {
			issues = append(issues, ProgramCompatibilityIssue{
				Kind:        ProgramIncompatibleInstruction,
				Name:        feature,
				Instruction: i,
				Err:         incompatibleFeature(feature, isaFeatureVersion(feature), err),
				programType: spec.Type,
			})
		}
	}
	return issues
}

func checkProgramMaps(spec *ProgramSpec) []ProgramCompatibilityIssue {
	var issues []ProgramCompatibilityIssue
	seen := make(map[MapType]bool)
	for i, ins := range spec.Instructions {
		m, ok := ins.Map().(*Map)
		if !ok || seen[m.Type()] {
			continue
		}
		seen[m.Type()] = true
		if err := compatProbes.mapType(m.Type()); errors.Is(err, ErrNotSupported) {
			issues = append(issues, ProgramCompatibilityIssue{
				Kind:        ProgramIncompatibleMap,
				Name:        m.Type().String(),
				Instruction: i,
				Err:         incompatibleFeature("map type "+m.Type().String(), mapTypeVersion(m.Type()), err),
				programType: spec.Type,
			})
		}
	}
	return issues
}

func helpersInVerifierLog(log []byte) []asm.BuiltinFunc {
	var helpers []asm.BuiltinFunc
	seen := make(map[asm.BuiltinFunc]bool)
	for _, line := range bytes.Split(log, []byte{'\n'}) {
		if !bytes.Contains(line, []byte("invalid func")) &&
			!bytes.Contains(line, []byte("unknown func")) &&
			!bytes.Contains(line, []byte("cannot use helper")) {
			continue
		}

		n, ok := lastDecimal(string(line))
		if !ok {
			continue
		}
		helper := asm.BuiltinFunc(n)
		if seen[helper] {
			continue
		}
		seen[helper] = true
		helpers = append(helpers, helper)
	}
	return helpers
}

func lastDecimal(s string) (uint32, bool) {
	var value uint32
	var found bool
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		n, err := strconv.ParseUint(s[start:i], 10, 32)
		if err == nil {
			value = uint32(n)
			found = true
		}
		i--
	}
	return value, found
}

type compatibilityProbes struct {
	programType func(ProgramType) error
	mapType     func(MapType) error
	helper      func(ProgramType, asm.BuiltinFunc) error
	v2          func() error
	v3          func() error
	v4          func() error
}

var compatProbes = compatibilityProbes{
	programType: probeProgramType,
	mapType:     probeMapType,
	helper:      probeProgramHelper,
	v2: func() error {
		return probeInstructionSet("v2 ISA", asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.JLT.Imm(asm.R0, 0, ""), asm.Mov.Imm(asm.R0, 1), asm.Return()})
	},
	v3: func() error {
		return probeInstructionSet("v3 ISA", asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.JLT.Imm32(asm.R0, 0, ""), asm.Mov.Imm(asm.R0, 1), asm.Return()})
	},
	v4: func() error {
		return probeInstructionSet("v4 ISA", asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.JEq.Imm(asm.R0, 1, ""),
			asm.Instruction{
				OpCode:   asm.OpCode(asm.Jump32Class).SetJumpOp(asm.Ja).SetSource(asm.ImmSource),
				Constant: 1,
			},
			asm.Mov.Imm(asm.R0, 1),
			asm.Return(),
		})
	},
}

func probeInstructionSet(name string, insns asm.Instructions) error {
	for i := range insns {
		insns[i].Offset = 0
		insns[i].Metadata = asm.Metadata{}
	}
	err := probeProgramSpec(&ProgramSpec{
		Type:         SocketFilter,
		Instructions: insns,
		License:      "MIT",
	})
	if errors.Is(err, sys.ENOTSUPP) {
		return ErrNotSupported
	}
	if err != nil && !errors.Is(err, ErrNotSupported) {
		return fmt.Errorf("probe %s: %w", name, err)
	}
	return err
}

func probeProgramType(pt ProgramType) error {
	if platform.IsWindows {
		return internal.ErrNotSupportedOnOS
	}

	spec := &ProgramSpec{
		Type:    pt,
		License: "GPL",
	}
	knownNotSupported := false

	switch pt {
	case CGroupSockAddr:
		spec.AttachType = AttachCGroupInet4Connect
	case CGroupSockopt:
		spec.AttachType = AttachCGroupGetsockopt
	case SkLookup:
		spec.AttachType = AttachSkLookup
	case Syscall:
		spec.Flags = sys.BPF_F_SLEEPABLE
	case Netfilter:
		spec.AttachType = AttachNetfilter
	case StructOps:
		knownNotSupported = true
	case Extension, LSM, Tracing:
		return nil
	}

	if err := probeProgramSpec(spec); err != nil {
		if knownNotSupported && errors.Is(err, sys.ENOTSUPP) {
			return nil
		}
		return err
	}
	return nil
}

func probeProgramSpec(spec *ProgramSpec) error {
	if len(spec.Instructions) == 0 {
		spec.Instructions = asm.Instructions{
			asm.LoadImm(asm.R0, 0, asm.DWord),
			asm.Return(),
		}
	}

	bytecode, err := marshalInstructions(spec.Instructions)
	if err != nil {
		return err
	}

	kv := spec.KernelVersion
	if spec.Type == Kprobe && kv == 0 {
		v, err := linux.KernelVersion()
		if err != nil {
			return fmt.Errorf("detecting kernel version: %w", err)
		}
		kv = v.Kernel()
	}

	attr := &sys.ProgLoadAttr{
		ProgType:           sys.ProgType(spec.Type),
		ProgFlags:          spec.Flags,
		ExpectedAttachType: sys.AttachType(spec.AttachType),
		License:            sys.NewStringPointer(spec.License),
		KernVersion:        kv,
		Insns:              sys.SlicePointer(bytecode),
		InsnCnt:            uint32(len(bytecode) / asm.InstructionSize),
	}

	fd, err := sys.ProgLoad(attr)
	if err == nil {
		_ = fd.Close()
		return nil
	}
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.E2BIG) {
		return ErrNotSupported
	}
	return err
}

func marshalInstructions(insns asm.Instructions) ([]byte, error) {
	buf := bytes.NewBuffer(make([]byte, 0, insns.Size()))
	if err := insns.Marshal(buf, internal.NativeEndian); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func probeProgramHelper(pt ProgramType, helper asm.BuiltinFunc) error {
	if platform.IsWindows {
		return internal.ErrNotSupportedOnOS
	}

	switch pt {
	case Extension, LSM, StructOps, Tracing:
		return fmt.Errorf("no feature probe for %v/%v", pt, helper)
	}

	insns := asm.Instructions{
		helper.Call(),
		asm.LoadImm(asm.R0, 0, asm.DWord),
		asm.Return(),
	}
	bytecode, err := marshalInstructions(insns)
	if err != nil {
		return err
	}

	spec := &ProgramSpec{
		Type:       pt,
		AttachType: AttachNone,
		License:    "GPL",
	}
	switch pt {
	case CGroupSockAddr:
		spec.AttachType = AttachCGroupInet4Connect
	case CGroupSockopt:
		spec.AttachType = AttachCGroupGetsockopt
	case SkLookup:
		spec.AttachType = AttachSkLookup
	case Syscall:
		spec.Flags = sys.BPF_F_SLEEPABLE
	case Netfilter:
		spec.AttachType = AttachNetfilter
	}

	kv := spec.KernelVersion
	if pt == Kprobe {
		v, err := linux.KernelVersion()
		if err != nil {
			return fmt.Errorf("detecting kernel version: %w", err)
		}
		kv = v.Kernel()
	}

	const logSize = 64 * 1024
	logBuf := make([]byte, logSize)
	attr := &sys.ProgLoadAttr{
		ProgType:           sys.ProgType(pt),
		ProgFlags:          spec.Flags,
		ExpectedAttachType: sys.AttachType(spec.AttachType),
		License:            sys.NewStringPointer(spec.License),
		KernVersion:        kv,
		Insns:              sys.SlicePointer(bytecode),
		InsnCnt:            uint32(len(bytecode) / asm.InstructionSize),
		LogLevel:           LogLevelBranch,
		LogSize:            logSize,
		LogBuf:             sys.SlicePointer(logBuf),
	}

	fd, err := sys.ProgLoad(attr)
	if err == nil {
		_ = fd.Close()
		return nil
	}

	if errors.Is(err, sys.ErrTokenCapabilities) {
		return err
	}
	if errors.Is(err, unix.EACCES) {
		// The verifier reached argument checking, so the helper is known.
		return nil
	}
	if !errors.Is(err, unix.EINVAL) {
		return err
	}

	end := bytes.IndexByte(logBuf, 0)
	if end < 0 {
		end = len(logBuf)
	}
	log := string(logBuf[:end])

	for _, line := range strings.Split(log, "\n") {
		if !strings.Contains(line, "invalid func") &&
			!strings.Contains(line, "program of this type cannot use helper") {
			continue
		}
		if n, ok := lastDecimal(line); ok && n == uint32(helper) {
			return ErrNotSupported
		}
	}
	if strings.Contains(log, "unknown func") {
		return ErrNotSupported
	}
	return err
}

func probeMapType(mt MapType) error {
	if platform.IsWindows {
		return internal.ErrNotSupportedOnOS
	}

	plat, rawType := platform.DecodeConstant(mt)
	if plat != platform.Native {
		return internal.ErrNotSupportedOnOS
	}

	attr := &sys.MapCreateAttr{MapType: sys.MapType(rawType)}
	known := true
	switch mt {
	case CGroupStorage, PerCPUCGroupStorage:
		attr.KeySize = uint32(8 + unsafe.Sizeof(int(0)))
		attr.ValueSize = 4
		attr.MaxEntries = 0
	case SkStorage, InodeStorage, TaskStorage, CgroupStorage:
		attr.KeySize = 4
		attr.ValueSize = 4
		attr.MaxEntries = 0
		attr.MapFlags = sys.BPF_F_NO_PREALLOC
		attr.BtfKeyTypeId = 1
		attr.BtfValueTypeId = 1
		attr.BtfFd = ^uint32(0)
	case ArrayOfMaps, HashOfMaps:
		attr.KeySize = 4
		attr.ValueSize = 4
		attr.MaxEntries = 1
		attr.InnerMapFd = ^uint32(0)
	case StackTrace:
		attr.KeySize = 4
		attr.ValueSize = 8
		attr.MaxEntries = 1
	case LPMTrie:
		attr.KeySize = 8
		attr.ValueSize = 8
		attr.MaxEntries = 1
		attr.MapFlags = sys.BPF_F_NO_PREALLOC
	case Queue, Stack:
		attr.KeySize = 0
		attr.ValueSize = 4
		attr.MaxEntries = 1
	case RingBuf, UserRingbuf:
		attr.KeySize = 0
		attr.ValueSize = 0
		attr.MaxEntries = uint32(os.Getpagesize())
	case BloomFilter:
		attr.KeySize = 0
		attr.ValueSize = 4
		attr.MaxEntries = 1
	case Arena:
		attr.KeySize = 0
		attr.ValueSize = 0
		attr.MaxEntries = 1
		attr.MapFlags = sys.BPF_F_MMAPABLE
	case StructOpsMap:
		attr.KeySize = 4
		attr.ValueSize = 4
		attr.MaxEntries = 1
		attr.BtfVmlinuxValueTypeId = 1
	case Hash, Array, ProgramArray, PerfEventArray, PerCPUHash, PerCPUArray,
		CGroupArray, LRUHash, LRUCPUHash, DevMap, SockMap, CPUMap, XSKMap,
		SockHash, ReusePortSockArray, DevMapHash:
		attr.KeySize = 4
		attr.ValueSize = 4
		attr.MaxEntries = 1
	default:
		known = false
	}

	if !known {
		return nil
	}

	fd, err := sys.MapCreate(attr)
	if err == nil {
		_ = fd.Close()
		return nil
	}

	switch {
	case errors.Is(err, unix.EBADF):
		// Expected for nested and storage map probes.
		return nil
	case errors.Is(err, sys.ENOTSUPP) && mt == StructOpsMap:
		return nil
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.E2BIG), errors.Is(err, sys.ENOTSUPP):
		return ErrNotSupported
	default:
		return err
	}
}

func mapTypeVersion(mt MapType) string {
	switch mt {
	case Hash, Array:
		return "3.19"
	case ProgramArray:
		return "4.2"
	case PerfEventArray:
		return "4.3"
	case PerCPUHash, PerCPUArray, StackTrace:
		return "4.6"
	case CGroupArray:
		return "4.8"
	case LRUHash, LRUCPUHash:
		return "4.10"
	case LPMTrie:
		return "4.11"
	case ArrayOfMaps, HashOfMaps:
		return "4.12"
	case DevMap, SockMap:
		return "4.14"
	case CPUMap:
		return "4.15"
	case XSKMap, SockHash:
		return "4.18"
	case CGroupStorage, ReusePortSockArray:
		return "4.19"
	case PerCPUCGroupStorage, Queue, Stack:
		return "4.20"
	case SkStorage:
		return "5.2"
	case DevMapHash:
		return "5.4"
	case StructOpsMap:
		return "5.6"
	case RingBuf:
		return "5.8"
	case InodeStorage:
		return "5.10"
	case TaskStorage:
		return "5.11"
	case BloomFilter:
		return "5.16"
	case UserRingbuf:
		return "6.1"
	case CgroupStorage:
		return "6.2"
	case Arena:
		return "6.9"
	default:
		return ""
	}
}

func programTypeVersion(pt ProgramType) string {
	switch pt {
	case SocketFilter:
		return "3.19"
	case Kprobe, SchedCLS, SchedACT:
		return "4.1"
	case TracePoint:
		return "4.7"
	case XDP:
		return "4.8"
	case PerfEvent:
		return "4.9"
	case CGroupSKB, CGroupSock, LWTIn, LWTOut, LWTXmit:
		return "4.10"
	case SockOps:
		return "4.13"
	case SkSKB:
		return "4.14"
	case CGroupDevice:
		return "4.15"
	case SkMsg, RawTracepoint, CGroupSockAddr:
		return "4.17"
	case LWTSeg6Local, LircMode2:
		return "4.18"
	case SkReuseport:
		return "4.19"
	case FlowDissector:
		return "4.20"
	case CGroupSysctl, RawTracepointWritable:
		return "5.2"
	case CGroupSockopt:
		return "5.3"
	case Tracing:
		return "5.5"
	case StructOps, Extension:
		return "5.6"
	case LSM:
		return "5.7"
	case SkLookup:
		return "5.9"
	case Syscall:
		return "5.14"
	case Netfilter:
		return "6.4"
	default:
		return ""
	}
}
