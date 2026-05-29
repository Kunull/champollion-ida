# IDA Pro VMProtect Deobfuscator Plugin — Architecture Document

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [VMProtect Internals](#2-vmprotect-internals)
3. [System Overview](#3-system-overview)
4. [Architecture Layers](#4-architecture-layers)
5. [Component Specifications](#5-component-specifications)
6. [Virtual Instruction IR](#6-virtual-instruction-ir)
7. [Analysis Pipeline](#7-analysis-pipeline)
8. [Symbolic Execution Engine](#8-symbolic-execution-engine)
9. [IDA / Hexrays Integration](#9-ida--hexrays-integration)
10. [Lifting Pipeline](#10-lifting-pipeline)
11. [UI & UX Design](#11-ui--ux-design)
12. [Data Flow Walkthrough](#12-data-flow-walkthrough)
13. [Algorithm Specifications](#13-algorithm-specifications)
14. [Testing Strategy](#14-testing-strategy)
15. [Performance Model](#15-performance-model)
16. [Implementation Roadmap](#16-implementation-roadmap)
17. [Prior Art & Differentiation](#17-prior-art--differentiation)

---

## 1. Problem Statement

VMProtect translates native x86/x64 code into a custom virtual machine. The
analyst sees the VM dispatcher loop and handler table instead of the original
logic. A function that originally contained 20 meaningful instructions may
become a VM entry stub jumping into thousands of obfuscated handler bytes.

No open-source IDA plugin handles this:
- VMAttack (2016): Python 2.7, no Hexrays integration, generic stack VMs only,
  requires manual VM context input, abandoned
- Nothing else exists for IDA that targets VMProtect specifically

This plugin automatically:
1. Detects VM entry stubs across the binary
2. Locates the handler dispatch table
3. Identifies and classifies each handler's semantics via symbolic execution
4. Disassembles the VM bytecode stream into virtual instructions
5. Lifts virtual instructions to native-equivalent pseudocode in Hexrays

**Scope:** VMProtect 2.x and 3.x, x86 and x64. No AI or probabilistic methods.
Every analysis step is deterministic and formally grounded.

---

## 2. VMProtect Internals

Understanding VMProtect's architecture is prerequisite to designing the plugin.

### 2.1 VM Entry

When VMProtect virtualizes a function, it replaces the function prologue with:

```asm
; x86
PUSH  <bytecode_offset>
JMP   vm_entry

; x64
MOV   rax, <bytecode_offset>
PUSH  rax
JMP   vm_entry
```

The pushed immediate is an offset into the VM bytecode blob. The VM entry
stub uses this offset to initialize the Virtual Instruction Pointer (VIP).

### 2.2 VM Entry Stub

The VM entry stub (one per binary, shared across all protected functions):

```asm
vm_entry:
    PUSHAD / PUSH all regs    ; save native context
    PUSHFD                    ; save flags
    MOV   VBP, RSP            ; VBP = virtual base pointer (context ptr)
    MOV   VIP, [RSP+saved_offset]  ; VIP = bytecode start (from PUSH above)
    MOV   VIP, [bytecode_base + VIP]  ; resolve absolute address
    JMP   dispatch
```

### 2.3 Virtual Context Layout (x64)

VMProtect maintains a virtual context block on the native stack:

```
[RSP+0x00]  vr0   (maps to RAX)
[RSP+0x08]  vr1   (maps to RCX)
[RSP+0x10]  vr2   (maps to RDX)
[RSP+0x18]  vr3   (maps to RBX)
[RSP+0x20]  vr4   (maps to RSP — saved native stack)
[RSP+0x28]  vr5   (maps to RBP)
[RSP+0x30]  vr6   (maps to RSI)
[RSP+0x38]  vr7   (maps to RDI)
[RSP+0x40]  vr8   (maps to R8)
...
[RSP+0x78]  vr15  (maps to R15)
[RSP+0x80]  vflags
[RSP+0x88]  VIP   (virtual instruction pointer)
[RSP+0x90]  KEY   (rolling decryption key, VMProtect 3.x)
```

The virtual stack grows downward from a separate region, distinct from the
virtual context block.

### 2.4 Handler Dispatch

The dispatch loop fetches the next handler index from the bytecode:

**VMProtect 2.x:**
```asm
dispatch:
    MOVZX  eax, BYTE PTR [VIP]     ; fetch bytecode byte
    INC    VIP                      ; advance VIP
    JMP    [handler_table + eax*8]  ; jump to handler
```

**VMProtect 3.x (with rolling key):**
```asm
dispatch:
    MOVZX  eax, BYTE PTR [VIP]     ; fetch bytecode byte
    XOR    eax, KEY                 ; decrypt with rolling key
    AND    eax, 0xFF                ; mask to 8 bits
    INC    VIP
    MOV    KEY, [VIP]               ; next key byte
    INC    VIP
    JMP    [handler_table + eax*8]
```

The handler table is a contiguous array of 256 pointers (8-byte entries on x64),
typically located in a `.vmp0` or `.text` section.

### 2.5 Handler Structure

Each handler is obfuscated with:
- Dead code insertion (instructions that compute values never used)
- Opaque predicates (always-true/false conditional jumps)
- Instruction substitution (ADD replaced with combinations of ADC, SBB, etc.)
- Junk calls to decoy functions

Despite this, every handler has a deterministic, finite effect on the virtual
context. This is the foundation of the deobfuscation approach.

A handler always ends by:
1. Reading the next bytecode byte(s) for the subsequent handler index
2. Potentially updating the rolling key
3. Jumping to the next handler via `JMP [handler_table + index*8]`

### 2.6 Common Virtual Instruction Classes

| Class       | Stack Effect | VIP Effect | Description                   |
|-------------|-------------|------------|-------------------------------|
| VPUSH_IMM   | -N          | +1 to +8   | Push immediate from bytecode  |
| VPUSH_REG   | -8          | +1         | Push virtual register         |
| VPOP_REG    | +8          | +1         | Pop into virtual register     |
| VADD        | +8          | 0          | Pop two, push sum             |
| VSUB        | +8          | 0          | Pop two, push difference      |
| VMUL        | +8          | 0          | Pop two, push product         |
| VAND        | +8          | 0          | Pop two, push AND             |
| VOR         | +8          | 0          | Pop two, push OR              |
| VXOR        | +8          | 0          | Pop two, push XOR             |
| VNOT        | 0           | 0          | Negate top of stack           |
| VSHR / VSHL | 0           | 0          | Shift top of stack            |
| VLOAD       | 0           | 0          | Dereference top → value       |
| VSTORE      | +16         | 0          | Pop addr, pop val, store      |
| VJMP        | +8          | bytecode   | Unconditional virtual jump    |
| VJCC        | +16         | bytecode   | Conditional virtual jump      |
| VCALL       | -8          | bytecode   | Virtual call                  |
| VRET        | +8          | bytecode   | Virtual return                |
| VNOP        | 0           | +1         | No operation                  |

### 2.7 VMProtect 2.x vs 3.x Differences

| Feature              | VMProtect 2.x         | VMProtect 3.x                    |
|----------------------|-----------------------|----------------------------------|
| Dispatch key         | None                  | Rolling XOR key                  |
| Handler obfuscation  | Moderate              | Heavy (MBA expressions in handlers) |
| Bytecode encryption  | None / simple XOR     | Key-dependent, per-function      |
| Handler count        | ~50–100 unique        | ~100–200 unique                  |
| Section name         | `.vmp0`, `.vmp1`      | `.vmp0`, `.vmp1`                 |
| Marker bytes         | `0xEB 0xXX` patterns  | Same                             |

---

## 3. System Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        IDA Pro / Hexrays                        │
│                                                                 │
│    Segments / Bytes        cfunc_t          Debugger API        │
└──────┬────────────────────────┬─────────────────────┬──────────┘
       │                        │                     │
       ▼                        ▼                     ▼
┌──────────────────────────────────────────────────────────────────┐
│                     IDA Integration Layer                        │
│   SegmentScanner   ActionHandler   HexraysHook   UIController   │
└──────────────────────────────┬───────────────────────────────────┘
                               │
                               ▼
┌──────────────────────────────────────────────────────────────────┐
│                     VM Structure Recovery                        │
│   VMEntryScanner   HandlerTableLocator   DispatchLoopAnalyzer   │
└──────────────────────────────┬───────────────────────────────────┘
                               │  (VMLayout: entry, table, handlers)
                               ▼
┌──────────────────────────────────────────────────────────────────┐
│                     Handler Analysis Engine                      │
│                                                                  │
│   MicrocodeNormalizer ──► SymbolicExecutor ──► SemanticClassifier│
│                                                                  │
│   (strips junk)         (computes effect)   (maps to VInstr type)│
└──────────────────────────────┬───────────────────────────────────┘
                               │  (HandlerDB: index → VInstrType)
                               ▼
┌──────────────────────────────────────────────────────────────────┐
│                     Bytecode Disassembler                        │
│   BytecodeDecoder       VInstrBuilder       CFGReconstructor     │
└──────────────────────────────┬───────────────────────────────────┘
                               │  (VProgram: list of VInstrs + CFG)
                               ▼
┌──────────────────────────────────────────────────────────────────┐
│                      Lifting Pipeline                            │
│   StackToSSA       VInstrToNative      CFGStructurer             │
└──────────────────────────────┬───────────────────────────────────┘
                               │  (NativeIR: SSA form)
                               ▼
┌──────────────────────────────────────────────────────────────────┐
│                     Hexrays Emitter                              │
│   CtreeBuilder     PseudocodeInjector    AnnotationWriter        │
└──────────────────────────────────────────────────────────────────┘
```

---

## 4. Architecture Layers

### Layer 1 — IDA Integration Layer
Owns all IDA SDK calls. Registers actions, hooks, and manages the plugin
lifecycle. Nothing outside this layer calls IDA APIs directly.

### Layer 2 — VM Structure Recovery
Statically identifies the VM entry points, handler dispatch table, and the
address range of each handler. No execution required — pure static analysis
of bytes and disassembly.

### Layer 3 — Handler Analysis Engine
For each handler: strip obfuscation via IDA's microcode, symbolically execute
to compute the handler's abstract effect on the virtual context, classify
into a virtual instruction type.

### Layer 4 — Bytecode Disassembler
Using the handler classification database, decode the VM bytecode stream into
a sequence of typed virtual instructions with operands. Reconstruct the virtual
CFG from virtual jump instructions.

### Layer 5 — Lifting Pipeline
Convert the stack-machine virtual program into SSA form, then to native-
equivalent IR. Reconstruct structured control flow.

### Layer 6 — Hexrays Emitter
Emit the lifted IR as Hexrays pseudocode in a new synthetic function, or as
a rich annotation in the original function's decompilation.

---

## 5. Component Specifications

### 5.1 VMEntryScanner

Scans all executable segments for the VM entry push pattern.

```python
class VMEntryScanner:
    # x86 pattern: PUSH imm32 followed by JMP to a fixed target
    PATTERN_X86 = bytes([0x68])          # PUSH imm32
    PATTERN_X64 = bytes([0x48, 0xB8])    # MOV RAX, imm64 (then PUSH RAX)
    
    def scan(self) -> list[VMEntry]:
        entries = []
        for seg in ida_segment.getseg_qty():
            entries.extend(self._scan_segment(seg))
        return entries
    
    def _scan_segment(self, seg: ida_segment.segment_t) -> list[VMEntry]:
        results = []
        ea = seg.start_ea
        while ea < seg.end_ea:
            if self._is_push_jmp_pattern(ea):
                target = self._resolve_jmp_target(ea)
                if self._is_vm_entry_stub(target):
                    bytecode_offset = self._read_push_immediate(ea)
                    results.append(VMEntry(ea=ea, vm_entry=target,
                                          bytecode_offset=bytecode_offset))
            ea = ida_bytes.next_head(ea, seg.end_ea)
        return results
    
    def _is_vm_entry_stub(self, ea: int) -> bool:
        # Heuristic: the target should save all registers, set up a stack frame,
        # and end with an indirect JMP through a table. Check:
        # 1. First instruction is PUSHAD/PUSHA or sequence of PUSHes
        # 2. Within 50 instructions: MOV reg, [reg+const] (load VIP)
        # 3. Within 50 instructions: JMP [reg*8+const] (handler table dispatch)
        return (self._has_full_reg_save(ea) and
                self._has_indirect_table_jmp(ea, search_depth=50))
```

### 5.2 HandlerTableLocator

Once the VM entry stub is identified, locate the handler table.

```python
class HandlerTableLocator:
    def locate(self, vm_entry: int) -> HandlerTable:
        # The dispatch loop contains: JMP [base + index*8]
        # Disassemble the dispatch loop to find this instruction
        dispatch_jmp = self._find_dispatch_jmp(vm_entry)
        
        # Extract the base address from the SIB/displacement
        table_base = self._extract_table_base(dispatch_jmp)
        
        # The table has 256 entries (one per byte value)
        # Validate: all entries should point to executable addresses
        entries = self._read_table(table_base, count=256)
        assert all(ida_bytes.is_code(ida_bytes.get_flags(e)) for e in entries)
        
        return HandlerTable(base=table_base, entries=entries)
    
    def _find_dispatch_jmp(self, vm_entry: int) -> int:
        # Walk instructions from vm_entry, follow JMPs, find indirect JMP
        # with SIB byte encoding [reg*8 + base]
        for ea in self._iter_reachable(vm_entry, max_depth=100):
            insn = ida_ua.insn_t()
            ida_ua.decode_insn(insn, ea)
            if insn.itype == ida_allins.NN_jmpni:   # JMP r/m
                if self._is_table_indexed(insn):
                    return ea
        raise VMStructureError("dispatch JMP not found")
```

### 5.3 MicrocodeNormalizer

Before symbolic execution, each handler is lifted to IDA's microcode IR
and normalized to remove obfuscation. This is the key step that makes
handler analysis tractable.

```python
class MicrocodeNormalizer:
    TARGET_MATURITY = ida_hexrays.MMAT_GLBOPT2  # after global opts, before codegen
    
    def normalize(self, handler_ea: int, handler_end: int) -> ida_hexrays.mba_t:
        # Generate microcode for the handler function range
        mbr = ida_hexrays.mba_ranges_t()
        mbr.ranges.push_back(ida_range.range_t(handler_ea, handler_end))
        
        hf = ida_hexrays.hexrays_failure_t()
        mba = ida_hexrays.gen_microcode(mbr, hf, None,
                                         ida_hexrays.DECOMP_NO_WAIT,
                                         self.TARGET_MATURITY)
        
        # Apply additional normalization passes:
        # 1. Constant propagation (resolves opaque predicates)
        # 2. Dead code elimination (removes junk instructions)
        # 3. Copy propagation (reduces chains of MOVs)
        self._run_const_propagation(mba)
        self._run_dead_code_elim(mba)
        self._run_copy_propagation(mba)
        
        return mba
```

**Why microcode maturity MMAT_GLBOPT2:**
At this level, IDA has already:
- Propagated constants through the instruction stream
- Resolved most opaque predicates (always-true/false conditions become direct jumps)
- Folded arithmetic identities

The remaining microcode is the semantic skeleton of the handler, stripped of
most obfuscation. This is what the symbolic executor operates on.

### 5.4 SymbolicExecutor

Symbolically executes the normalized microcode to compute the handler's
abstract effect on the virtual context.

**State:** Abstract values for every virtual context slot (virtual registers,
VSP, VIP, KEY).

```python
@dataclass
class AbstractContext:
    vregs: dict[int, AbstractValue]   # vreg index → abstract value
    vsp: AbstractValue                # virtual stack pointer
    vip: AbstractValue                # virtual instruction pointer
    key: AbstractValue                # rolling key (VMProtect 3.x)
    memory: AbstractMemory            # abstract memory model

class AbstractValue:
    # Can be:
    #   Concrete(n)           - known integer value
    #   Symbolic(name)        - unknown, represented by a Z3 BitVec
    #   Expr(op, left, right) - arithmetic/boolean expression

class SymbolicExecutor:
    def execute(
        self,
        mba: ida_hexrays.mba_t,
        initial: AbstractContext,
    ) -> AbstractContext:
        ctx = initial.copy()
        
        # Process each microcode basic block in topological order
        for blk in self._topo_order(mba):
            for insn in blk.head:
                ctx = self._step(insn, ctx)
        
        return ctx
    
    def _step(
        self,
        insn: ida_hexrays.minsn_t,
        ctx: AbstractContext,
    ) -> AbstractContext:
        match insn.opcode:
            case ida_hexrays.m_mov:
                val = self._eval(insn.r, ctx)
                return self._assign(insn.d, val, ctx)
            
            case ida_hexrays.m_add:
                l = self._eval(insn.l, ctx)
                r = self._eval(insn.r, ctx)
                val = abstract_add(l, r, insn.d.size)
                return self._assign(insn.d, val, ctx)
            
            # ... all microcode opcodes
            
            case ida_hexrays.m_ldx:  # load from memory
                addr = self._eval(insn.r, ctx)
                val = ctx.memory.load(addr, insn.d.size)
                return self._assign(insn.d, val, ctx)
            
            case ida_hexrays.m_stx:  # store to memory
                addr = self._eval(insn.d, ctx)
                val = self._eval(insn.l, ctx)
                return ctx.memory.store(addr, val, insn.l.size)
```

### 5.5 SemanticClassifier

Maps the abstract context delta produced by symbolic execution to a known
virtual instruction type.

```python
@dataclass
class ContextDelta:
    vsp_delta: int              # change in VSP (positive = pop, negative = push)
    vip_delta: AbstractValue    # how VIP changed (constant or symbolic)
    vregs_read: set[int]        # which virtual registers were read
    vregs_written: dict[int, AbstractValue]  # which were written and to what
    memory_reads: list[MemAccess]
    memory_writes: list[MemAccess]
    bytecode_bytes_consumed: int  # how many bytes after handler index

class SemanticClassifier:
    def classify(self, delta: ContextDelta) -> VInstrType:
        # Match delta against known patterns:
        
        # VPUSH_IMM: VSP decreases by 8, VIP advances by N bytes (imm size),
        #            memory write to [VSP] with value from bytecode
        if (delta.vsp_delta == -8 and
            isinstance(delta.vip_delta, Concrete) and
            delta.vip_delta.value > 0 and
            self._writes_to_vstack(delta.memory_writes)):
            imm_size = delta.bytecode_bytes_consumed
            return VInstrType.VPUSH_IMM(size=imm_size)
        
        # VPUSH_REG: VSP decreases by 8, reads from a virtual register,
        #            writes that value to [VSP]
        if (delta.vsp_delta == -8 and
            len(delta.vregs_read) == 1 and
            self._writes_to_vstack(delta.memory_writes)):
            reg_idx = next(iter(delta.vregs_read))
            return VInstrType.VPUSH_REG(reg=reg_idx)
        
        # VADD: VSP increases by 8 (net pop of 1 after reading 2 and writing 1),
        #       no vreg reads, memory: read [VSP], read [VSP+8], write [VSP+8] with sum
        if (delta.vsp_delta == 8 and
            self._is_binary_stack_op(delta, op=AbstractOp.ADD)):
            return VInstrType.VADD
        
        # ... 30+ more patterns
        
        # Fallback: unknown handler
        return VInstrType.VUNKNOWN
```

**Matching strategy:** Patterns are checked in specificity order (most specific
first). The first matching pattern wins. All ~25 common virtual instruction
types have corresponding patterns derived from VMProtect analysis.

### 5.6 BytecodeDecoder

With the handler database built, decode the VM bytecode starting from the
entry point offset.

```python
class BytecodeDecoder:
    def decode(
        self,
        bytecode_start: int,
        handler_db: HandlerDB,
        vm_version: VMVersion,
    ) -> VProgram:
        vip = bytecode_start
        instrs = []
        key = 0  # rolling key for VMProtect 3.x
        
        while True:
            # Read handler index byte
            raw_byte = ida_bytes.get_byte(vip)
            vip += 1
            
            # Decrypt if VMProtect 3.x
            if vm_version == VMVersion.V3:
                handler_idx = raw_byte ^ key
                key = ida_bytes.get_byte(vip)
                vip += 1
            else:
                handler_idx = raw_byte
            
            # Look up handler type
            vinstr_type = handler_db.lookup(handler_idx)
            
            # Decode operands based on handler type
            operands, bytes_consumed = self._decode_operands(vinstr_type, vip)
            vip += bytes_consumed
            
            instr = VInstr(
                type=vinstr_type,
                operands=operands,
                bytecode_ea=vip - bytes_consumed - 1,
            )
            instrs.append(instr)
            
            if vinstr_type == VInstrType.VRET:
                break
            if vinstr_type == VInstrType.VJMP:
                vip = operands[0].value  # absolute target
        
        return VProgram(instrs=instrs, entry=bytecode_start)
```

### 5.7 CFGReconstructor

Build a CFG over the decoded virtual instructions. Virtual jumps become CFG
edges. This is necessary before SSA construction.

```python
class CFGReconstructor:
    def build(self, program: VProgram) -> VirtualCFG:
        # 1. Identify all branch targets (from VJMP / VJCC operands)
        targets = self._collect_targets(program)
        
        # 2. Split instruction list at branch targets → basic blocks
        blocks = self._split_at_targets(program.instrs, targets)
        
        # 3. Add edges
        cfg = VirtualCFG()
        for blk in blocks:
            last = blk.last_instr()
            if last.type == VInstrType.VJMP:
                cfg.add_edge(blk, self._block_at(blocks, last.operands[0].value))
            elif last.type == VInstrType.VJCC:
                cfg.add_edge(blk, self._block_at(blocks, last.operands[0].value))
                cfg.add_edge(blk, blk.fallthrough())
            elif last.type != VInstrType.VRET:
                cfg.add_edge(blk, blk.fallthrough())
        
        return cfg
```

---

## 6. Virtual Instruction IR

The internal representation of a decoded virtual program.

```python
@dataclass
class VInstr:
    type: VInstrType
    operands: list[VOperand]
    bytecode_ea: int        # address of bytecode bytes in binary
    handler_ea: int         # address of handler that implements this
    size: int               # bytes consumed from bytecode stream

@dataclass
class VOperand:
    kind: VOperandKind      # IMM, VREG, VSTACK, MEM
    value: int              # for IMM: the constant; for VREG: register index
    width: int              # bit width: 8, 16, 32, 64

class VInstrType(Enum):
    # Stack operations
    VPUSH_IMM8   = "vpush_imm8"
    VPUSH_IMM16  = "vpush_imm16"
    VPUSH_IMM32  = "vpush_imm32"
    VPUSH_IMM64  = "vpush_imm64"
    VPUSH_REG    = "vpush_reg"
    VPOP_REG     = "vpop_reg"
    
    # Arithmetic
    VADD   = "vadd"
    VSUB   = "vsub"
    VMUL   = "vmul"
    VIMUL  = "vimul"
    VDIV   = "vdiv"
    VIDIV  = "vidiv"
    VNEG   = "vneg"
    
    # Bitwise
    VAND  = "vand"
    VOR   = "vor"
    VXOR  = "vxor"
    VNOT  = "vnot"
    VSHL  = "vshl"
    VSHR  = "vshr"
    VSAR  = "vsar"
    
    # Memory
    VLOAD8   = "vload8"
    VLOAD16  = "vload16"
    VLOAD32  = "vload32"
    VLOAD64  = "vload64"
    VSTORE8  = "vstore8"
    VSTORE16 = "vstore16"
    VSTORE32 = "vstore32"
    VSTORE64 = "vstore64"
    
    # Control flow
    VJMP  = "vjmp"
    VJCC  = "vjcc"     # conditional jump (flags on virtual stack)
    VCALL = "vcall"
    VRET  = "vret"
    
    # Special
    VENTER   = "venter"   # VM entry
    VEXIT    = "vexit"    # VM exit (return to native)
    VNOP     = "vnop"
    VUNKNOWN = "vunknown"

@dataclass
class VirtualCFG:
    blocks: list[VBasicBlock]
    edges: list[tuple[VBasicBlock, VBasicBlock]]
    entry: VBasicBlock

@dataclass
class VBasicBlock:
    instrs: list[VInstr]
    preds: list['VBasicBlock']
    succs: list['VBasicBlock']
```

---

## 7. Analysis Pipeline

```
Binary on disk (IDA loaded)
         │
         ▼
┌─────────────────────┐
│  VMEntryScanner     │  find all PUSH+JMP stubs → VMEntry list
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ HandlerTableLocator │  find dispatch JMP → 256-entry table
└──────────┬──────────┘
           │
           ▼
┌─────────────────────────────────────────────────────┐
│           Handler Analysis (per handler × 256)       │
│                                                      │
│  ┌──────────────────┐   ┌──────────────────────┐    │
│  │MicrocodeNormalizer│→ │  SymbolicExecutor     │    │
│  │  (strip junk)    │   │  (compute Δcontext)   │    │
│  └──────────────────┘   └──────────┬───────────┘    │
│                                    │                  │
│                          ┌─────────▼──────────┐      │
│                          │ SemanticClassifier  │      │
│                          │ (Δctx → VInstrType) │      │
│                          └─────────────────────┘      │
└─────────────────────────────────────────────────────┘
           │  HandlerDB: {handler_idx → VInstrType}
           ▼
┌─────────────────────┐
│  BytecodeDecoder    │  walk bytecode → list of VInstrs
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│  CFGReconstructor   │  virtual jumps → VirtualCFG
└──────────┬──────────┘
           │  VProgram + VirtualCFG
           ▼
┌─────────────────────────────────────────────────────┐
│                  Lifting Pipeline                    │
│  StackToSSA  →  VInstrToNative  →  CFGStructurer    │
└──────────┬──────────────────────────────────────────┘
           │  NativeIR (SSA)
           ▼
┌─────────────────────┐
│   HexraysEmitter    │  NativeIR → synthetic cfunc_t
└─────────────────────┘
```

---

## 8. Symbolic Execution Engine

### 8.1 Abstract Domain

The abstract domain tracks values through handler execution. Three value
kinds are used:

```
AbstractValue ::=
    Concrete(n: int, width: int)       -- known constant
  | Symbolic(id: int, width: int)      -- unknown input variable
  | Expr(op: Op, args: list[AbstractValue], width: int)  -- compound expression
```

Concrete values allow constant folding (resolves opaque predicates).
Symbolic values propagate through expressions. Exprs accumulate until
they can be evaluated to Concrete or matched against a pattern.

### 8.2 Abstract Memory Model

```python
class AbstractMemory:
    """
    Tracks reads and writes to memory during handler symbolic execution.
    Three memory regions are distinguished:
      - Virtual context block (addressed relative to VBP)
      - Virtual stack (addressed relative to VSP)
      - Native heap/global (all other addresses)
    """
    def load(self, addr: AbstractValue, size: int) -> AbstractValue:
        region = self._classify(addr)
        if region == Region.VCONTEXT:
            slot = self._vcontext_slot(addr)
            return self._vcontext[slot]
        elif region == Region.VSTACK:
            offset = self._vstack_offset(addr)
            return self._vstack.get(offset, Symbolic(fresh_id(), size*8))
        else:
            return Symbolic(fresh_id(), size*8)  # unknown native memory
    
    def store(self, addr: AbstractValue, val: AbstractValue, size: int):
        region = self._classify(addr)
        if region == Region.VCONTEXT:
            slot = self._vcontext_slot(addr)
            self._vcontext[slot] = val
        elif region == Region.VSTACK:
            offset = self._vstack_offset(addr)
            self._vstack[offset] = val
```

### 8.3 Z3 for Opaque Predicate Resolution

During symbolic execution, conditional branches in handler code may be
opaque predicates (always-true or always-false). These are resolved via Z3
before processing:

```python
def resolve_branch(
    self,
    condition: AbstractValue,
    solver: z3.Solver,
) -> BranchOutcome:
    z3_cond = abstract_to_z3(condition)
    
    # Check if condition is always true
    solver.push()
    solver.add(z3.Not(z3_cond))
    if solver.check() == z3.unsat:
        solver.pop()
        return BranchOutcome.ALWAYS_TRUE
    solver.pop()
    
    # Check if condition is always false
    solver.push()
    solver.add(z3_cond)
    if solver.check() == z3.unsat:
        solver.pop()
        return BranchOutcome.ALWAYS_FALSE
    solver.pop()
    
    # Genuinely conditional (actual branch in handler logic — rare but possible)
    return BranchOutcome.CONDITIONAL
```

Opaque predicates resolve to ALWAYS_TRUE or ALWAYS_FALSE, allowing the
symbolic executor to take the correct single path through the handler.

---

## 9. IDA / Hexrays Integration

### 9.1 Plugin Entry Points

```python
class VMDeobfuscatorPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_HIDE
    comment = "VMProtect Deobfuscator"
    wanted_name = "VMDeobfuscator"
    wanted_hotkey = "Ctrl+Shift+V"
    
    def init(self) -> int:
        if not ida_hexrays.init_hexrays_plugin():
            return ida_idaapi.PLUGIN_SKIP
        register_actions()
        return ida_idaapi.PLUGIN_KEEP
    
    def run(self, arg: int):
        deobfuscate_current_function()
```

### 9.2 Registered Actions

| Action ID          | Menu                          | Hotkey       |
|--------------------|-------------------------------|--------------|
| vmp:scan_binary    | Edit > VMP > Scan Binary      | (none)       |
| vmp:deobf_function | Edit > VMP > This Function    | Ctrl+Shift+V |
| vmp:show_panel     | View > Open Subviews > VMP    | (none)       |
| vmp:show_bytecode  | Right-click VM entry          | Alt+V        |
| vmp:show_handlers  | Edit > VMP > Handler Map      | (none)       |

### 9.3 Creating a Synthetic Hexrays Function

The lifted native IR is emitted as a new IDA function with full Hexrays
pseudocode. This requires building a synthetic `cfunc_t`:

```python
class HexraysEmitter:
    def emit(self, native_ir: NativeIR, original_ea: int) -> int:
        # Allocate a synthetic function address in IDA's "virtual" segment
        synth_ea = self._alloc_synthetic_ea()
        
        # Create the function in IDA
        ida_funcs.add_func(synth_ea)
        func = ida_funcs.get_func(synth_ea)
        
        # Build microcode directly (bypasses disassembly)
        mba = self._ir_to_microcode(native_ir, func)
        
        # Store as decompilation result for this address
        # When analyst opens the original VM entry, they see the lifted code
        cfunc = ida_hexrays.cfunc_t(func, mba)
        ida_hexrays.set_user_defined_cfunc(original_ea, cfunc)
        
        return synth_ea
```

### 9.4 IDA Segment for VM Metadata

A dedicated IDA segment `VMDB` is created to store:
- Handler classification table
- Bytecode disassembly (viewable as assembly)
- Cross-references between VM entries and their lifted counterparts

---

## 10. Lifting Pipeline

### 10.1 Stack to SSA (StackToSSA)

The virtual program is stack-machine code. Convert to SSA register form:

```
Step 1: Stack slot naming
  For each point in the program, assign names to stack slots:
    slot_0 = top of stack
    slot_1 = second element
    ... etc.

Step 2: Convert each virtual instruction:
    VPUSH_IMM k   →   slot_N = k          (new slot at top)
    VPOP_REG r    →   vreg_r = slot_0     (consume top slot)
    VADD          →   slot_N = slot_0 + slot_1; pop 2, push 1
    ...

Step 3: Apply SSA renaming (standard Braun et al. algorithm)
  - Insert phi-nodes at CFG join points
  - Rename all variable definitions to unique names
```

```python
class StackToSSA:
    def convert(self, program: VProgram, cfg: VirtualCFG) -> SSAProgram:
        # Phase 1: determine stack depth at each CFG point
        depths = self._compute_stack_depths(cfg)
        
        # Phase 2: convert stack instructions to register assignments
        ssa = SSAProgram()
        for blk in cfg.blocks:
            depth = depths[blk]
            for instr in blk.instrs:
                ssa_instrs = self._convert_instr(instr, depth)
                ssa.add(ssa_instrs)
                depth = self._update_depth(depth, instr)
        
        # Phase 3: insert phi-functions at join points
        self._insert_phis(ssa, cfg)
        
        # Phase 4: rename into SSA form
        self._rename(ssa, cfg)
        
        return ssa
```

### 10.2 Virtual to Native Instruction Mapping (VInstrToNative)

```python
class VInstrToNative:
    def convert(self, ssa: SSAProgram) -> NativeIR:
        ir = NativeIR()
        for instr in ssa.instrs:
            match instr.type:
                case VInstrType.VADD:
                    ir.add(IRBinOp(IRBinOp.ADD, instr.dst, instr.src1, instr.src2))
                
                case VInstrType.VLOAD64:
                    ir.add(IRLoad(instr.dst, instr.addr, width=64))
                
                case VInstrType.VSTORE32:
                    ir.add(IRStore(instr.addr, instr.val, width=32))
                
                case VInstrType.VJCC:
                    ir.add(IRBranch(instr.cond, instr.true_target, instr.false_target))
                
                case VInstrType.VEXIT:
                    # VM exit: restore native registers from virtual context
                    for i, native_reg in enumerate(NATIVE_REG_MAP):
                        ir.add(IRAssign(native_reg, SSAVar(f"vreg_{i}")))
                    ir.add(IRReturn())
        
        return ir
```

### 10.3 CFG Structuring (CFGStructurer)

Convert the IR CFG (which may have arbitrary jumps) into structured control
flow (if/else, while loops) for clean pseudocode output.

Uses the **Relooper algorithm** (same algorithm used by Emscripten and LLVM
for WebAssembly CFG structuring):

```python
class CFGStructurer:
    """
    Implements the Relooper algorithm for recovering structured control flow
    from an arbitrary CFG. Produces a tree of structured blocks:
      - Simple: single basic block
      - Loop: a loop with a header and body
      - Multiple: an if/else or switch
    """
    def structure(self, cfg: NativeCFG) -> StructuredBlock:
        return self._reloop(cfg.blocks, cfg.entry)
    
    def _reloop(self, blocks: set, entry: Block) -> StructuredBlock:
        if len(blocks) == 1:
            return SimpleBlock(entry)
        
        # Identify loop headers (blocks that dominate a back-edge source)
        loops = self._find_natural_loops(blocks, entry)
        if loops:
            header, body = loops[0]
            inner = self._reloop(body, header)
            rest = blocks - body
            return LoopBlock(header=header, body=inner,
                           next=self._reloop(rest, self._loop_exit(loops[0])))
        
        # No loops: find the immediate dominator tree and structure as if/else
        return self._structure_acyclic(blocks, entry)
```

---

## 11. UI & UX Design

### 11.1 Operation Modes

**Scan mode:** "Edit > VMP > Scan Binary" — runs VMEntryScanner over the
entire binary. Reports how many VM entries found, whether a handler table
was located, VMProtect version detected.

**Function mode:** "Edit > VMP > This Function" — deobfuscates the VM entry
at the current cursor position. Shows lifted pseudocode in a new decompiler
tab.

**Interactive handler view:** Shows the handler classification table with
the ability to drill into any handler.

### 11.2 Main Panel

```
┌─────────────────────────────────────────────────────────────┐
│  VMProtect Deobfuscator                             [⚙] [?] │
├─────────────────────────────────────────────────────────────┤
│  Binary: sample.exe        VMProtect: 3.x    Arch: x64      │
│  VM Entries found: 23      Handler table: 0x140025000       │
│  Handlers classified: 249/256 (7 unknown)                   │
├─────────────────────────────────────────────────────────────┤
│  VM Entries                                                  │
│  0x140001000  vm_entry_0    [Lifted ✓]  → sub_140001000_vmp │
│  0x140001120  vm_entry_1    [Lifting…]                       │
│  0x140001340  vm_entry_2    [Pending]                        │
│  ...                                                         │
├─────────────────────────────────────────────────────────────┤
│  Handler Map   Bytecode View   Lifted Pseudocode             │
├─────────────────────────────────────────────────────────────┤
│  [Scan Binary]  [Lift All]  [Export Report]  [Settings]     │
└─────────────────────────────────────────────────────────────┘
```

### 11.3 Handler Map View

```
┌─────────────────────────────────────────────────────────────┐
│  Handler Map (256 entries)                                   │
├──────────┬───────────────┬──────────────┬───────────────────┤
│  Index   │  Handler EA   │  Type        │  Bytecode consumed │
│  0x00    │  0x14002A100  │  VPUSH_IMM64 │  8 bytes          │
│  0x01    │  0x14002A280  │  VADD        │  0 bytes          │
│  0x02    │  0x14002A400  │  VPOP_REG    │  1 byte           │
│  ...                                                         │
│  0xFE    │  0x14002B100  │  VJCC        │  8 bytes          │
│  0xFF    │  0x14002B200  │  VUNKNOWN    │  ?                │
└─────────────────────────────────────────────────────────────┘
```

### 11.4 Bytecode View

Shows the decoded VM bytecode as a disassembly listing:

```
; VMProtect bytecode for vm_entry_0 (0x140001000)
; Bytecode start: 0x14005A000

0x14005A000:  VPUSH_IMM64  0x0000000140003000  ; push address
0x14005A009:  VPUSH_REG    vr4                 ; push RSP (saved)
0x14005A00A:  VADD                             ; compute offset
0x14005A00B:  VSTORE64                         ; store result
0x14005A00C:  VPUSH_IMM32  0x14                ; push constant
0x14005A011:  VPUSH_REG    vr0                 ; push RAX
0x14005A012:  VADD
0x14005A013:  VJCC         0x14005A100         ; conditional jump
  ...
```

### 11.5 Lifted Pseudocode

The lifted code appears as a standard Hexrays decompilation tab:

```c
// Lifted from VMProtect bytecode @ 0x14005A000
// VMProtect 3.x, x64, 23 virtual instructions

__int64 __fastcall sub_140001000_vmp(__int64 a1, __int64 a2)
{
    __int64 v0;
    __int64 v1;
    
    v0 = *((_QWORD *)a1 + 0x14);
    v1 = v0 + a2;
    if (v1 > 0x1000)
        return -1;
    *(_QWORD *)(a1 + 8) = v1;
    return 0;
}
```

---

## 12. Data Flow Walkthrough

### Example: Deobfuscating a simple VMProtect 3.x function

```
1. Analyst right-clicks a PUSH+JMP stub at 0x140001000
   Selects "Edit > VMP > This Function"

2. VMEntryScanner confirms: PUSH 0x5A000; JMP vm_entry
   bytecode_offset = 0x5A000

3. HandlerTableLocator finds dispatch loop at vm_entry+0x3A
   Handler table at 0x14002A000, 256 entries

4. Handler Analysis (runs once per session, cached):
   For each of 256 handler table entries:
     a. Determine handler address range
     b. MicrocodeNormalizer: gen_microcode at MMAT_GLBOPT2
        → strips opaque predicates, dead code, junk calls
     c. SymbolicExecutor: run abstract interpretation
        → produces ContextDelta
     d. SemanticClassifier: delta → VInstrType
   
   Results: 249/256 classified, 7 VUNKNOWN

5. BytecodeDecoder: starting at bytecode_base + 0x5A000
   Handler 0x00: VPUSH_IMM64, consume 8 bytes → VPUSH 0x140003000
   Handler 0x01: VPUSH_REG,  consume 1 byte  → VPUSH vr4
   Handler 0x02: VADD,       consume 0 bytes → VADD
   Handler 0x03: VSTORE64,   consume 0 bytes → VSTORE64
   ...
   Handler 0xFE: VJCC,       consume 8 bytes → VJCC 0x14005A100
   Handler 0x0B: VRET,       consume 0 bytes → VRET
   → VProgram: 23 virtual instructions

6. CFGReconstructor:
   VJCC at index 13 splits into two blocks
   → VirtualCFG: 3 basic blocks, 4 edges

7. StackToSSA:
   Stack operations become SSA variables: s0, s1, s2...
   Phi nodes inserted at join point
   → SSAProgram: 23 SSA instructions

8. VInstrToNative:
   VPUSH/VPOP → direct assignments
   VADD → IRBinOp(ADD)
   VSTORE64 → IRStore(addr=s2, val=s0, width=64)
   VJCC → IRBranch(cond=flags_s3, true=block1, false=block2)
   VEXIT → IRReturn(vr0)
   → NativeIR: 15 IR statements

9. CFGStructurer (Relooper):
   No loops found (acyclic CFG)
   VJCC → if/else block
   → StructuredIR

10. HexraysEmitter:
    Allocates synthetic function at 0x180001000
    Builds cfunc_t from structured IR
    Registers as user-defined decompilation for 0x140001000

11. Analyst sees standard Hexrays pseudocode tab
    Function renamed: sub_140001000_vmp
    Panel updated: "Lifted ✓"
```

---

## 13. Algorithm Specifications

### 13.1 VM Entry Detection Heuristic

Scoring function for candidate VM entry stubs. A function scores as a VM
entry if it exhibits the following observable properties within 60 instructions:

```
Score += 10   if first instruction saves all registers (PUSHAD or 8+ consecutive PUSHes)
Score += 10   if there is an indirect JMP through a table ([reg*8 + base])
Score += 5    if there is a MOV loading from a previously pushed value (VIP init)
Score += 5    if a global base pointer is established (VBP-like register)
Score -= 20   if the function contains a RET (real functions return; entry stubs do not)
Score -= 10   if function size < 40 instructions (too small to be a VM entry)

Threshold: score >= 20 → classified as VM entry stub
```

### 13.2 Handler Boundary Detection

Each handler begins at a handler table pointer and ends where the dispatch
JMP is reached. Boundaries are computed by:

```
1. Start at handler_table[i]
2. Disassemble forward, following only unconditional JMPs
3. Stop when: JMP [handler_table + reg*8 + base] is reached
   (this is the re-dispatch — the tail of every handler)
4. All instructions from start to stop = handler body
```

Handlers may overlap or share code via JMPs. The boundary algorithm
produces a set of (start, end) pairs per handler index.

### 13.3 Abstract Interpretation Fixed Point

For handlers with loops (rare but possible due to obfuscation), symbolic
execution uses a fixed-point iteration with widening:

```
State_0 = initial abstract context
repeat:
  State_{i+1} = execute(handler_body, State_i)
  if State_{i+1} == State_i:
    break                    # fixed point reached
  if iterations > MAX:
    State_{i+1} = widen(State_i, State_{i+1})  # force convergence
```

Widening replaces values that differ between iterations with Top (unknown),
ensuring termination.

### 13.4 Relooper Algorithm (Simplified)

```
reloop(blocks B, entry E):
  if |B| = 1:
    return Simple(E)

  loops = find_natural_loops(B, E)
  if loops not empty:
    (header H, body L) = loops[0]
    inner = reloop(L, H)
    outer = reloop(B - L, loop_exit_target(H, L))
    return Loop(header=H, body=inner, next=outer)

  # Acyclic: structure as if/else
  dom = build_dominator_tree(B, E)
  branches = successors(E)
  if |branches| = 2:
    (true_branch, false_branch) = branches
    true_body  = dominated_by(dom, true_branch) - dominated_by(dom, false_branch)
    false_body = dominated_by(dom, false_branch) - dominated_by(dom, true_branch)
    merge = first block dominated by E but not by either branch
    return Multiple(
      cond=E.branch_cond,
      true=reloop(true_body, true_branch),
      false=reloop(false_body, false_branch),
      next=reloop(B - true_body - false_body - {E}, merge)
    )
```

---

## 14. Testing Strategy

### 14.1 Unit Tests

**VMEntryScanner:**
- Synthetic binaries with known PUSH+JMP patterns → detected
- Real functions without VM entry → not detected (no false positives)

**HandlerTableLocator:**
- Known handler table addresses in test binaries → correctly located
- Table validation: all entries point to valid code

**MicrocodeNormalizer:**
- Handlers with known junk code → junk stripped in normalized form
- Handler semantics preserved after normalization (verified by Z3)

**SymbolicExecutor:**
- 25 manually crafted handlers with known semantics → correct ContextDelta
- Opaque predicate resolution: always-true predicates resolve to true

**SemanticClassifier:**
- All 25 known VInstrTypes correctly classified from their ContextDelta
- Unknown handlers return VUNKNOWN (no false classification)

**StackToSSA:**
- Simple push/pop/add sequences → correct SSA register assignment
- CFG join points → phi-nodes correctly placed and renamed

### 14.2 Integration Tests

**Test corpus:**

| Binary              | VMProtect Version | Expected entries | Expected lift success |
|---------------------|-------------------|------------------|-----------------------|
| simple_arith.exe    | 2.x x86           | 1                | 100%                  |
| simple_arith.exe    | 3.x x64           | 1                | 100%                  |
| string_decrypt.exe  | 3.x x64           | 3                | ≥ 90%                 |
| real_malware_A.exe  | 2.x x86           | varies           | ≥ 70%                 |
| real_malware_B.exe  | 3.x x64           | varies           | ≥ 70%                 |

**Correctness validation:** For test binaries with source, compile with and
without VMProtect, run both versions with the same inputs, compare outputs.
The lifted pseudocode must produce equivalent behavior.

### 14.3 Differential Testing

For each lifted function:
1. Identify concrete input values from function signature
2. Execute original VM (under IDA debugger or with Unicorn emulation)
3. Execute lifted pseudocode symbolically with same inputs
4. Verify Z3: ∀ inputs: original_output == lifted_output

This gives a correctness guarantee on the lifting, not just the handler
classification.

### 14.4 Handler Coverage Regression

Track the percentage of handler table entries successfully classified across
a corpus of VMProtect binaries. Any commit that reduces coverage by > 1% is
blocked.

---

## 15. Performance Model

### 15.1 One-Time Handler Analysis Cost

Handler analysis runs once per binary. Results are cached in `<idb>.vmdb`.

| Step                     | Cost per handler | × 256 handlers |
|--------------------------|-----------------|----------------|
| MicrocodeNormalizer      | 50–200 ms       | 13–51 s        |
| SymbolicExecutor         | 10–100 ms       | 3–26 s         |
| SemanticClassifier       | < 1 ms          | < 1 s          |
| **Total (first run)**    |                 | **~15–80 s**   |
| **Subsequent runs**      |                 | **< 1 s** (cached) |

### 15.2 Per-Function Lifting Cost

| Step                | Cost           |
|---------------------|----------------|
| BytecodeDecoder     | < 100 ms       |
| CFGReconstructor    | < 50 ms        |
| StackToSSA          | < 200 ms       |
| VInstrToNative      | < 100 ms       |
| CFGStructurer       | < 200 ms       |
| HexraysEmitter      | 200–500 ms     |
| **Total**           | **< 2 s**      |

### 15.3 Async Architecture

Handler analysis runs in a background thread. IDA remains responsive.
Results apply incrementally — as each handler is classified, the UI updates.

---

## 16. Implementation Roadmap

### Phase 1 — VM Structure Recovery (Weeks 1–3)

- [ ] VMEntryScanner: PUSH+JMP pattern detection
- [ ] VM entry stub heuristic scoring
- [ ] HandlerTableLocator: dispatch JMP identification
- [ ] Handler boundary detection
- [ ] VMProtect version detection (2.x vs 3.x, x86 vs x64)
- [ ] Unit tests: structure recovery on known samples

### Phase 2 — Handler Analysis (Weeks 4–8)

- [ ] MicrocodeNormalizer: gen_microcode wrapper + normalization passes
- [ ] Abstract domain: Concrete, Symbolic, Expr value types
- [ ] AbstractMemory: VCONTEXT / VSTACK / NATIVE region classification
- [ ] SymbolicExecutor: all microcode opcodes
- [ ] Z3 opaque predicate resolution
- [ ] SemanticClassifier: all 25 VInstrType patterns
- [ ] HandlerDB: persistent SQLite cache
- [ ] Unit tests: 25 handler types × classification accuracy

### Phase 3 — Bytecode Disassembly (Weeks 9–10)

- [ ] BytecodeDecoder: VIP walking + operand decoding
- [ ] VMProtect 3.x rolling key handling
- [ ] CFGReconstructor: virtual jump → CFG edges
- [ ] Bytecode view in IDA (custom disassembly listing)
- [ ] Integration tests: known bytecode sequences

### Phase 4 — Lifting (Weeks 11–13)

- [ ] StackToSSA: stack slot naming, phi insertion, renaming
- [ ] VInstrToNative: all VInstrType → NativeIR mappings
- [ ] CFGStructurer: Relooper algorithm
- [ ] HexraysEmitter: synthetic cfunc_t construction
- [ ] Differential testing harness (Unicorn + Z3)

### Phase 5 — UI & Polish (Weeks 14–16)

- [ ] Main plugin panel
- [ ] Handler map view
- [ ] Bytecode view (custom IDA viewer)
- [ ] Lifted pseudocode tab integration
- [ ] Async handler analysis with progress reporting
- [ ] Session persistence (vmdb cache)
- [ ] Competition writeup and demo video

---

## 17. Prior Art & Differentiation

| Tool        | Target           | Static | Hexrays | Lifts code | Active | IDA version |
|-------------|------------------|--------|---------|------------|--------|-------------|
| VMAttack    | Generic stack VM | Partial| No      | No         | No     | IDA 6.x     |
| **Ours**    | VMProtect 2/3    | Yes    | **Yes** | **Yes**    | Yes    | IDA 8.x/9.x |

**Key differentiators:**

1. **VMProtect-specific** — targets the handler table structure, rolling key
   dispatch, and virtual context layout of VMProtect 2.x and 3.x specifically.
   Generic VM analysis misses these details and produces poor results.

2. **IDA microcode normalization** — uses IDA's own optimizer to strip handler
   obfuscation before symbolic execution. This leverages Hexrays' substantial
   investment in deobfuscation rather than reimplementing it.

3. **Full code lifting to Hexrays pseudocode** — the analyst sees clean C
   pseudocode, not raw bytecode or abstract handler annotations. No prior
   open-source tool achieves this for VMProtect.

4. **Z3-verified correctness** — differential testing against Unicorn emulation
   confirms the lifted pseudocode is semantically equivalent to the VM.

5. **Python 3, IDA 8.x/9.x** — VMAttack requires Python 2.7 and targets
   IDA 6.x-era APIs. This plugin targets the current IDA SDK.

6. **Deterministic, formal methods only** — symbolic execution over IDA's
   own microcode IR, Z3 for opaque predicate resolution, Relooper for CFG
   structuring. No probabilistic or sampling-based components.
