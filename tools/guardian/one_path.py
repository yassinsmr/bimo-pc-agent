"""One-path assembly (local only, no PC entry, execution not deployed).

Joins the parts that existed separately: durable ledger (audit) +
stop supervisor (real stop) + island feed (projection). Every ledger
record is projected onto the island as it is written, and the same
projection can be rebuilt from the ledger alone after a restart, so
the island never shows a state the audit chain cannot prove.

Heat gate: a run refuses to start without a heat reading at or below
the limit. A caller may pass a bare value (heat_c) or a heat source
callable (heat_source) returning (value_c, taken_at_monotonic); a
source reading must also prove freshness through heat_source, so a
stale or future-dated number refuses before any intent. A trusted
sensor on the PC is still outstanding and waits for Yassin's entry
word, so this gate proves refusal behaviour only, not real
temperatures.
"""
import math

from durable_ledger import DurableLedger, LedgerCorrupt
from heat_source import HeatSourceRefused, fresh_heat_c
from island_feed import IslandFeed
from part_card import PinnedRun
from stop_supervisor import run_supervised


class HeatGateRefused(Exception):
    pass


def project_record(feed, rec):
    """Project one durable-ledger record onto the island. Never raises:
    a projection fault must not break the audited run; the ledger
    remains the source of truth and replay can rebuild the island."""
    try:
        event = rec.get("event")
        if event == "intent":
            feed.task_started(rec.get("task"))
        elif event == "stop_requested":
            feed.stopping()
        elif event == "end":
            feed.task_finished(rec.get("status"))
    except Exception:
        pass


def _scan_semantics(records):
    """Validate generation semantics over the whole chain before
    anything is projected. Returns (projections, latest_task,
    latest_status, open_gens): projections are the records that may
    repaint the island, in order; latest_status is the latest
    generation's terminal status, or "unknown" while it is open,
    or None when the ledger holds no generation. A broken chain
    raises LedgerCorrupt with nothing projected -- never a
    partial-good island."""
    open_gens = {}          # gen -> task name
    started_gens = set()
    stop_gens = set()
    latest_gen = None
    latest_task = None
    latest_status = None
    projections = []
    for rec in records:
        event = rec.get("event")
        seq = rec["seq"]
        if event == "intent":
            if "gen" in rec:
                raise LedgerCorrupt(f"seq {seq}: intent carries a gen")
            if not isinstance(rec.get("task"), str) \
                    or not rec["task"].strip():
                raise LedgerCorrupt(f"seq {seq}: intent without a task")
            open_gens[seq] = rec["task"]
            latest_gen = seq
            latest_task = rec["task"]
            latest_status = "unknown"
            projections.append(rec)
            continue
        gen = rec.get("gen")
        if gen is not None and type(gen) is not int:
            # True == 1 would forge generation 1 membership.
            raise LedgerCorrupt(f"seq {seq}: gen {gen!r} is not an int")
        if event in ("started", "stop_requested", "end"):
            if gen not in open_gens:
                raise LedgerCorrupt(
                    f"seq {seq}: {event} for generation {gen!r} "
                    "that is not open")
            if "task" in rec and rec["task"] != open_gens[gen]:
                raise LedgerCorrupt(
                    f"seq {seq}: {event} task {rec['task']!r} does not "
                    f"match intent task {open_gens[gen]!r}")
            if event == "started":
                if gen in started_gens:
                    raise LedgerCorrupt(
                        f"seq {seq}: duplicate started for gen {gen}")
                started_gens.add(gen)
            elif event == "stop_requested":
                if gen not in started_gens or gen in stop_gens:
                    raise LedgerCorrupt(
                        f"seq {seq}: stop_requested without one start")
                stop_gens.add(gen)
            elif event == "end":
                if rec.get("status") not in ("ok", "stopped", "error"):
                    raise LedgerCorrupt(
                        f"seq {seq}: end status {rec.get('status')!r} "
                        "is not a terminal status")
                if rec["status"] in ("ok", "stopped") \
                        and gen not in started_gens:
                    # A child that never started cannot finish ok or
                    # be stopped; error (launch failure) may.
                    raise LedgerCorrupt(
                        f"seq {seq}: end {rec['status']} without started")
                del open_gens[gen]
                if gen == latest_gen:
                    latest_status = rec["status"]
            if gen == latest_gen:
                projections.append(rec)
        elif gen is not None and gen not in open_gens:
            raise LedgerCorrupt(
                f"seq {seq}: {event} for generation {gen!r} "
                "that is not open")
    return projections, latest_task, latest_status, open_gens


def replay(ledger_path, feed=None):
    """Rebuild island state from the durable ledger alone.

    DurableLedger.read already proves sequence, previous-hash linkage
    and every record hash, and refuses a tampered or truncated
    (torn-tail) ledger named. Replay additionally proves generation
    semantics over the WHOLE chain before projecting anything: an
    intent opens its own seq as a generation, started/stop_requested/
    end must name an open generation, end closes it exactly once,
    and an end status outside ok/stopped/error is corruption, not
    a guess. A record that breaks these rules raises LedgerCorrupt
    and the feed is left exactly as it was.

    Only the latest generation drives the island: a stale generation
    ending after a newer intent must not repaint the island. Any
    generation still open at end of ledger has no terminal record, so
    its outcome is unproven and the island shows unknown for that
    task instead of running.
    """
    feed = feed if feed is not None else IslandFeed()
    records = DurableLedger.read(ledger_path)
    projections, _task, _status, open_gens = _scan_semantics(records)
    _project_replay(feed, projections, open_gens)
    return feed


def _project_replay(feed, projections, open_gens):
    """Project proven history onto an idle island, aged stale.

    Replaying into a live feed would repaint current truth with old
    records, and stamping replay time would claim fresh for history:
    both refuse/age instead. An unresolved older generation still
    shows unknown -- it may be a lost child, never hidden by a
    newer done."""
    if feed.view()["state"] != "idle":
        raise LedgerCorrupt(
            "replay into a non-idle island refused; feed untouched")
    for rec in projections:
        project_record(feed, rec)
    if open_gens:
        unresolved = max(open_gens)
        feed.unknown(open_gens[unresolved])
    if projections or open_gens:
        feed.mark_replayed_stale()


def rebuild_state(ledger_path, card=None, journal_path=None, feed=None):
    """Rebuild full state from durable records alone after a restart.

    Task status and island projection come from the durable ledger;
    the part-card pin, started steps and conflict evidence come
    from the card journal. Both chains are fully proven before
    anything is projected or returned: a tampered/truncated ledger
    or journal refuses named (LedgerCorrupt/CardRefused) and the
    feed is untouched -- never a partial-good state. An open
    generation rebuilds as unknown, never running.
    """
    feed = feed if feed is not None else IslandFeed()
    records = DurableLedger.read(ledger_path)
    projections, task, status, open_gens = _scan_semantics(records)
    card_run = None
    if journal_path is not None:
        if card is None:
            raise LedgerCorrupt(
                "card journal given without the pinned card")
        card_run = PinnedRun.restore(card, journal_path)
        _prove_journal_binding(records, card_run)
    _project_replay(feed, projections, open_gens)
    return {"task": task, "task_status": status, "feed": feed,
            "card_run": card_run, "records": len(records),
            "unresolved_generations": sorted(open_gens)}


def _prove_journal_binding(records, card_run):
    """Journal and ledger must prove they belong to the same run.

    Every intent written under a pinned card carries its pin (and
    step); a journal swapped in from another run, or cleanly rolled
    back past a step the ledger proves ran, refuses named instead
    of resurrecting state. A journal with started steps but no
    bound generation in the ledger is unproven, never partial."""
    bound_steps = []
    for rec in records:
        if rec.get("event") != "intent" or "card_pin" not in rec:
            continue
        if rec["card_pin"] != card_run.pin:
            raise LedgerCorrupt(
                f"seq {rec['seq']}: intent card pin does not match "
                "journal pin; journal/ledger mismatch refused")
        if "card_step" in rec:
            bound_steps.append(rec["card_step"])
    for step in bound_steps:
        if step not in card_run.started_steps:
            raise LedgerCorrupt(
                f"ledger proves step {step!r} ran under this pin but "
                "journal lacks it; rolled-back journal refused")
    if card_run.started_steps and not bound_steps:
        raise LedgerCorrupt(
            "journal has started steps but ledger holds no bound "
            "generation; journal/ledger mismatch refused")


def run_one_path(ledger_path, task, argv, timeout_s, heat_c=None,
                 heat_limit_c=85.0, feed=None, grace_s=2.0, card_run=None,
                 card_action=None, heat_source=None, heat_max_age_s=10.0,
                 card_step=None, card_evidence=None, card_now=None,
                 windows_job_factory=None):
    """Run argv through ledger + supervisor + island, or refuse.

    Returns (SupervisedResult, feed). Raises HeatGateRefused before
    any intent is written when heat is missing or over the limit:
    nothing ran, the island stays as it was, the ledger gains no
    half-open generation.
    """
    feed = feed if feed is not None else IslandFeed()
    # Pinned part card gate: an action outside the pinned scope refuses
    # before any intent is written (zero effect).
    if card_run is not None:
        card_run.check_scope(card_action)
    if heat_source is not None and heat_c is not None:
        raise HeatGateRefused(
            "both heat value and heat source given; refusing to start")
    if heat_source is not None:
        try:
            heat_c = fresh_heat_c(heat_source, max_age_s=heat_max_age_s)
        except HeatSourceRefused as exc:
            raise HeatGateRefused(str(exc)) from exc
    if heat_c is None:
        raise HeatGateRefused("no heat reading; refusing to start")
    # NaN compares False against every limit, so an invalid reading
    # would slip the gate and start (Ganter pulse 847 hole 2).
    # Only a finite, non-negative number is a heat reading.
    for name, value in (("heat", heat_c), ("heat limit", heat_limit_c)):
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value < 0:
            raise HeatGateRefused(
                f"invalid {name} reading {value!r}; refusing to start")
    # Plain floats only from here: a float subclass overriding
    # __gt__ must not lie its way past the limit comparison.
    heat_c = float(heat_c)
    heat_limit_c = float(heat_limit_c)
    if heat_c == 0.0:
        raise HeatGateRefused(
            "heat reading 0C is a dead sensor; refusing to start")
    if not 10.0 <= heat_c <= 150.0:
        raise HeatGateRefused(
            f"heat reading {heat_c}C implausible; refusing to start")
    # The adopted red threshold is 90C CPU; a limit above it
    # disables the gate, so it refuses instead of running hot.
    if heat_limit_c > 90.0:
        raise HeatGateRefused(
            f"heat limit {heat_limit_c}C over 90C bound; refusing")
    # 90C is the red stop line itself (>=90 stops everywhere else);
    # equality with a 90 limit must not run on it.
    if heat_c >= 90.0:
        raise HeatGateRefused(
            f"heat {heat_c}C at/over 90C red line; refusing")
    if heat_c > heat_limit_c:
        raise HeatGateRefused(
            f"heat {heat_c}C over limit {heat_limit_c}C; refusing")
    # Step gate last, after scope and heat: a heat refusal must not
    # consume the pinned step, and a duplicate/unknown step refuses
    # before any intent is written (zero effect).
    if card_run is not None and card_step is not None:
        card_run.start_step(card_step, card_evidence, now=card_now)
    intent_fields = None
    if card_run is not None:
        # Bind intent to the pinned card so rebuild can prove the
        # journal and ledger belong to the same run.
        intent_fields = {"card_pin": card_run.pin}
        if card_step is not None:
            intent_fields["card_step"] = str(card_step)
    with DurableLedger(ledger_path) as ledger:
        result = run_supervised(
            ledger, task, argv, timeout_s, grace_s=grace_s,
            on_record=lambda rec: project_record(feed, rec),
            windows_job_factory=windows_job_factory,
            intent_fields=intent_fields)
    return result, feed
