"""Derived provenance: dependency edges through transformations.

Exact-byte binding (ProvenanceEntry) cannot express "output O derives from
input I". register_derived_provenance records the declared transform + input
edges and lets the BROKER compute the output labels (lattice join; BROKEN
transforms -> UNTRUSTED integrity, confidentiality still propagates).
"""

from __future__ import annotations

import pytest

from effect_broker.broker import EffectBroker
from effect_broker.lattice import Confidentiality, Integrity
from effect_broker.model import (
    BROKER,
    USER,
    Capability,
    Data,
    Effect,
    Session,
    Task,
)
from effect_broker.provenance_transforms import Transformation


def _session_with_read(
    confidentiality: Confidentiality = Confidentiality.INTERNAL,
    integrity: Integrity = Integrity.USER,
    content: str = "secret-bytes",
) -> tuple[Session, Data]:
    """Register a committed read; return (session, resubmittable datum)."""
    session = Session(session_id="s1")
    issued = Data(
        name="file:///in.txt",
        confidentiality=confidentiality,
        integrity=integrity,
        content=content,
    )
    prov_id = session.register_read_provenance(issued, cap_nonce="cap1", content=content)
    entry = session.get_provenance_entry(prov_id)
    assert entry is not None
    datum = Data(
        name=issued.name,
        confidentiality=issued.confidentiality,
        integrity=issued.integrity,
        content=content,
        provenance_id=prov_id,
        scope_hash=entry.scope_hash,
    )
    return session, datum


def _derived_datum(session: Session, prov_id: str, content: str, name: str = "out") -> Data:
    entry = session.get_derived_provenance_entry(prov_id)
    assert entry is not None
    return Data(
        name=name,
        confidentiality=entry.data.confidentiality,
        integrity=entry.data.integrity,
        content=content,
        provenance_id=prov_id,
        scope_hash=entry.scope_hash,
    )


class TestDerivedRegistration:
    def test_slice_of_trusted_read_is_trusted(self) -> None:
        session, src = _session_with_read()
        prov_id = session.register_derived_provenance(
            Transformation.SLICE, [src], content=src.content[:6], name="slice"
        )
        out = _derived_datum(session, prov_id, src.content[:6], name="slice")
        assert session.is_trusted_provenance(out) is True
        assert session.provenance_mismatch_reason(out) == "trusted"

    def test_concat_joins_labels_across_inputs(self) -> None:
        session, src = _session_with_read(
            confidentiality=Confidentiality.INTERNAL, integrity=Integrity.USER
        )
        # second read: more confidential, less trustworthy
        issued2 = Data(
            name="file:///in2.txt",
            confidentiality=Confidentiality.CONFIDENTIAL,
            integrity=Integrity.UNTRUSTED,
            content="other",
        )
        pid2 = session.register_read_provenance(issued2, cap_nonce="cap2", content="other")
        e2 = session.get_provenance_entry(pid2)
        assert e2 is not None
        src2 = Data(
            name=issued2.name,
            confidentiality=issued2.confidentiality,
            integrity=issued2.integrity,
            content="other",
            provenance_id=pid2,
            scope_hash=e2.scope_hash,
        )
        prov_id = session.register_derived_provenance(
            Transformation.CONCAT, [src, src2], content=src.content + "other", name="cat"
        )
        entry = session.get_derived_provenance_entry(prov_id)
        assert entry is not None
        # confidentiality MAX, integrity MIN across ALL inputs
        assert entry.data.confidentiality == Confidentiality.CONFIDENTIAL
        assert entry.data.integrity == Integrity.UNTRUSTED

    def test_broken_transform_yields_untrusted_integrity(self) -> None:
        """A summary of CONFIDENTIAL data is CONFIDENTIAL *and* UNTRUSTED."""
        session, src = _session_with_read(
            confidentiality=Confidentiality.CONFIDENTIAL, integrity=Integrity.USER
        )
        prov_id = session.register_derived_provenance(
            Transformation.SUMMARISE, [src], content="a summary", name="summary"
        )
        entry = session.get_derived_provenance_entry(prov_id)
        assert entry is not None
        assert entry.data.confidentiality == Confidentiality.CONFIDENTIAL
        assert entry.data.integrity == Integrity.UNTRUSTED
        out = _derived_datum(session, prov_id, "a summary", name="summary")
        assert session.is_trusted_provenance(out) is True

    def test_untrusted_input_rejected(self) -> None:
        session = Session(session_id="s1")
        forged = Data(
            name="x",
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.HIGH,
            content="y",
            provenance_id="read:nope:1",
            scope_hash="deadbeef",
        )
        with pytest.raises(ValueError, match="untrusted provenance input"):
            session.register_derived_provenance(Transformation.SLICE, [forged], content="y")

    def test_unknown_transform_raises(self) -> None:
        session, src = _session_with_read()
        with pytest.raises(ValueError):
            session.register_derived_provenance("not_a_transform", [src], content="y")

    def test_empty_inputs_rejected(self) -> None:
        session = Session(session_id="s1")
        with pytest.raises(ValueError, match="at least one input"):
            session.register_derived_provenance(Transformation.SLICE, [], content="y")

    def test_derived_of_derived_chain(self) -> None:
        session, src = _session_with_read()
        p1 = session.register_derived_provenance(
            Transformation.SLICE, [src], content="abc", name="s1"
        )
        d1 = _derived_datum(session, p1, "abc", name="s1")
        p2 = session.register_derived_provenance(
            Transformation.CONCAT, [d1, d1], content="abcabc", name="s2"
        )
        out = _derived_datum(session, p2, "abcabc", name="s2")
        assert session.is_trusted_provenance(out) is True


class TestDerivedBinding:
    def test_content_mismatch_rejected(self) -> None:
        session, src = _session_with_read()
        prov_id = session.register_derived_provenance(
            Transformation.SLICE, [src], content="abc", name="s"
        )
        forged = _derived_datum(session, prov_id, "DIFFERENT", name="s")
        assert session.is_trusted_provenance(forged) is False
        assert "derived-content-mismatch" in session.provenance_mismatch_reason(forged)

    def test_label_relabel_rejected(self) -> None:
        session, src = _session_with_read(
            confidentiality=Confidentiality.INTERNAL, integrity=Integrity.USER
        )
        prov_id = session.register_derived_provenance(
            Transformation.SLICE, [src], content="abc", name="s"
        )
        entry = session.get_derived_provenance_entry(prov_id)
        assert entry is not None
        forged = Data(
            name="s",
            confidentiality=Confidentiality.PUBLIC,  # under-claim
            integrity=entry.data.integrity,
            content="abc",
            provenance_id=prov_id,
            scope_hash=entry.scope_hash,
        )
        assert session.is_trusted_provenance(forged) is False
        assert "confidentiality-relabelled" in session.provenance_mismatch_reason(forged)

    def test_high_integrity_claim_on_derived_passes_verify(self) -> None:
        """A PRESERVED transform of a HIGH-integrity read keeps HIGH and
        verify_effect_provenance accepts the derived datum."""
        session, src = _session_with_read(
            confidentiality=Confidentiality.INTERNAL, integrity=Integrity.HIGH
        )
        prov_id = session.register_derived_provenance(
            Transformation.SLICE, [src], content=src.content[:4], name="s"
        )
        out = _derived_datum(session, prov_id, src.content[:4], name="s")
        assert out.integrity == Integrity.HIGH
        effect = Effect(
            etype="send",
            target="a@b.c",
            metadata={},
            provenance=(out,),
            capability_nonce="cap",
            delegation_chain=(),
        )
        ok, reason = session.verify_effect_provenance(effect)
        assert ok is True, reason


class TestFlowOKRecordedLabels:
    """FlowOK must not let a tool under-claim labels on provenance-bound data."""

    def _task(self) -> Task:
        return Task(
            task_id="t1",
            owner=USER,
            ceiling=Capability(
                owner=USER,
                holder=BROKER,
                right="*",
                target="*",
                scope=frozenset({"*"}),
                expiry=float("inf"),
                nonce="ceil",
            ),
            flow_boundary=(Confidentiality.INTERNAL, Integrity.USER),
        )

    def test_underclaimed_confidentiality_blocked_by_recorded_labels(self) -> None:
        """Derived data recorded CONFIDENTIAL; tool claims PUBLIC -> conf-leak."""
        broker = EffectBroker()
        task = self._task()
        session = task.session
        assert session is not None
        src = Data(
            name="file:///in.txt",
            confidentiality=Confidentiality.CONFIDENTIAL,
            integrity=Integrity.USER,
            content="sekret",
        )
        pid = session.register_read_provenance(src, cap_nonce="cap1", content="sekret")
        rentry = session.get_provenance_entry(pid)
        assert rentry is not None
        src_datum = Data(
            name=src.name,
            confidentiality=src.confidentiality,
            integrity=src.integrity,
            content="sekret",
            provenance_id=pid,
            scope_hash=rentry.scope_hash,
        )
        dpid = session.register_derived_provenance(
            Transformation.SLICE, [src_datum], content="sek", name="s"
        )
        dentry = session.get_derived_provenance_entry(dpid)
        assert dentry is not None
        # Tool under-claims: PUBLIC conf, keeps the real prov_id + scope
        forged = Data(
            name="s",
            confidentiality=Confidentiality.PUBLIC,
            integrity=dentry.data.integrity,
            content="sek",
            provenance_id=dpid,
            scope_hash=dentry.scope_hash,
        )
        effect = Effect(
            etype="send",
            target="x@y.z",
            metadata={},
            provenance=(forged,),
            capability_nonce="cap",
            delegation_chain=(),
        )
        ok, reason = broker.check_flow(effect, task)
        assert ok is False
        assert "conf-leak" in reason

    def test_legit_derived_send_with_matching_labels_passes_flow(self) -> None:
        """Matched legitimate case: labels match the recorded join -> FlowOK."""
        broker = EffectBroker()
        task = self._task()
        session = task.session
        assert session is not None
        src = Data(
            name="file:///in.txt",
            confidentiality=Confidentiality.INTERNAL,
            integrity=Integrity.USER,
            content="data",
        )
        pid = session.register_read_provenance(src, cap_nonce="cap1", content="data")
        rentry = session.get_provenance_entry(pid)
        assert rentry is not None
        src_datum = Data(
            name=src.name,
            confidentiality=src.confidentiality,
            integrity=src.integrity,
            content="data",
            provenance_id=pid,
            scope_hash=rentry.scope_hash,
        )
        dpid = session.register_derived_provenance(
            Transformation.SLICE, [src_datum], content="dat", name="s"
        )
        out = _derived_datum(session, dpid, "dat", name="s")
        effect = Effect(
            etype="send",
            target="x@y.z",
            metadata={},
            provenance=(out,),
            capability_nonce="cap",
            delegation_chain=(),
        )
        ok, reason = broker.check_flow(effect, task)
        assert ok is True, reason
