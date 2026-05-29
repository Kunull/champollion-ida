import pytest
from plugin.ir import VInstrType
from plugin.abstract import MemRegion, Concrete, Symbolic
from plugin.symbolic import ContextDelta
from plugin.classifier import SemanticClassifier, HandlerDB, ClassifiedHandler


def make_delta(**kwargs) -> ContextDelta:
    defaults = dict(
        vsp_delta=None,
        vip_delta=None,
        bc_bytes_consumed=0,
        vregs_read=set(),
        vregs_written={},
        memory_accesses=[],
        key_consumed=False,
        is_vm_exit=False,
        reliable=True,
        error="",
    )
    defaults.update(kwargs)
    return ContextDelta(**defaults)


clf = SemanticClassifier()


def test_classify_vpush_imm32():
    delta = make_delta(vsp_delta=-8, bc_bytes_consumed=4)
    h = clf.classify(delta, 0, 0x1000)
    assert h.vtype == VInstrType.VPUSH_IMM32
    assert h.imm_size == 4


def test_classify_vpush_imm64():
    delta = make_delta(vsp_delta=-8, bc_bytes_consumed=8)
    h = clf.classify(delta, 1, 0x1010)
    assert h.vtype == VInstrType.VPUSH_IMM64


def test_classify_vpush_imm8():
    delta = make_delta(vsp_delta=-8, bc_bytes_consumed=1)
    h = clf.classify(delta, 2, 0x1020)
    assert h.vtype == VInstrType.VPUSH_IMM8


def test_classify_vpush_reg():
    delta = make_delta(vsp_delta=-8, bc_bytes_consumed=0, vregs_read={3})
    h = clf.classify(delta, 3, 0x1030)
    assert h.vtype == VInstrType.VPUSH_REG
    assert h.reg_index == 3


def test_classify_vpop_reg():
    delta = make_delta(vsp_delta=8, bc_bytes_consumed=0, vregs_written={5: Concrete(0, 64)})
    h = clf.classify(delta, 4, 0x1040)
    assert h.vtype == VInstrType.VPOP_REG
    assert h.reg_index == 5


def test_classify_vexit():
    delta = make_delta(is_vm_exit=True)
    h = clf.classify(delta, 5, 0x1050)
    assert h.vtype == VInstrType.VEXIT


def test_classify_vnop():
    delta = make_delta(vsp_delta=0, bc_bytes_consumed=0)
    h = clf.classify(delta, 6, 0x1060)
    assert h.vtype == VInstrType.VNOP


def test_classify_unreliable():
    delta = make_delta(reliable=False, error="timeout")
    h = clf.classify(delta, 7, 0x1070)
    assert h.vtype == VInstrType.VUNKNOWN


def test_classify_vjmp():
    delta = make_delta(vsp_delta=8, bc_bytes_consumed=8)
    h = clf.classify(delta, 8, 0x1080)
    assert h.vtype == VInstrType.VJMP


# ------------------------------------------------------------------
# HandlerDB
# ------------------------------------------------------------------

def test_handlerdb_store_lookup():
    db = HandlerDB()
    h  = ClassifiedHandler(index=42, handler_ea=0x5000, vtype=VInstrType.VADD)
    db.store(h)
    result = db.lookup(42)
    assert result is not None
    assert result.vtype == VInstrType.VADD


def test_handlerdb_lookup_missing():
    db = HandlerDB()
    assert db.lookup(99) is None


def test_handlerdb_coverage():
    db = HandlerDB()
    for i in range(10):
        vtype = VInstrType.VADD if i < 8 else VInstrType.VUNKNOWN
        db.store(ClassifiedHandler(index=i, handler_ea=0x1000+i, vtype=vtype))
    assert db.classified_count() == 8
    assert db.unknown_count()    == 2
    assert db.coverage_pct()     == 80.0


def test_handlerdb_all_sorted():
    db = HandlerDB()
    db.store(ClassifiedHandler(index=5, handler_ea=0x5000, vtype=VInstrType.VADD))
    db.store(ClassifiedHandler(index=2, handler_ea=0x2000, vtype=VInstrType.VSUB))
    db.store(ClassifiedHandler(index=9, handler_ea=0x9000, vtype=VInstrType.VMUL))
    handlers = db.all()
    assert [h.index for h in handlers] == [2, 5, 9]
