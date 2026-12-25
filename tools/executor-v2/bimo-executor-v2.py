#!/usr/bin/env python3
"""BIMO executor v2.1 — local plan-executor daemon for Yassin's PC.

Council-reviewed 2026-12-22 (5 advisors, all B; fixes applied in 2.1).
Honest boundary: whoever holds the token controls the PC as Yassin. The verb
fences are accident guards against BIMO's own wrong plans, not containment.
confirmed=true is BIMO's discipline flag (set only on Yassin's actual word),
not independent proof of his confirmation.

- Binds 127.0.0.1 ONLY, bearer token (local file, constant-time compare,
  rotation procedure in report; Windows ACL set by deploy script via icacls).
- Whole plan validated before any step runs; allowed verbs only, no shell.
- send/submit: confirmed=true AND expect_text re-verified in foreground
  immediately before paste+Enter; never retried, never on_fail-skipped.
- No retry on non-idempotent verbs. Stop-on-mismatch. Plan deadline + cancel.
- plan_id mandatory for non-idempotent plans, claimed BEFORE execution.
- Fail-closed UIA: observation errors raise; assert_absent never passes blind.
- Audit JSONL: text and error details hashed/coded, never raw.
- observe defaults to "none" (no snapshot tax); "diff"/"text" opt-in.
- click_text / snapshot_elements: element-addressed, no screenshot round-trip.
- Native Win32 clipboard (no PowerShell spawn), save/restore best-effort.
- CDP predefined actions on dedicated profile only; no free JS eval.
- Scoped file verbs inside Documents\\BIMO only; write needs confirmed=true.
- Yassin-activity guard: refuse input verbs if physical input <2s ago.
- Threaded server: health/cancel stay responsive during long waits;
  plans themselves are serialized with a lock.
Reversible: stop scheduled task / delete Documents\\BIMO\\executor.
"""
import base64, codecs, copy, json, math, os, re, secrets, socket, stat, sys, tempfile, threading, time, unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "2.1.0"
PORT = 8766
CDP_PORT = 9222
MAX_STEPS = 50
CACHE_TTL_S = 3600
WAIT_MAX_S = 120
MAX_TEXT = 20000
MAX_BODY = 262144
MAX_DEADLINE_S = 600
MAX_DIR_SCAN = 50000  # cycle 739: hard ceiling, explicit error past it
MAX_STATE_BYTES = 1048576  # cycle 741: bounded state-file reads (1 MiB)
MAX_TOKEN_BYTES = 4096  # cycle 741: a real token is tens of bytes
MAX_AUDIT_BYTES = 4194304  # cycle 745: audit rotation cap (4 MiB, +1 archive)
MAX_SCREENSHOT_BYTES = 26214400  # cycle 748 council: retained failure shots cap (25 MiB total)
DEFAULT_DEADLINE_S = 180
READ_DEADLINE_S = 3.0  # cycle 749/751: total header+body read deadline from accept (localhost client sends in one write; 10s was 3x the needed pre-auth hold)
MAX_CONNECTIONS = 16  # cycle 751: concurrent handler cap, pre-auth (legit peak ~3: plan+cancel+health)
MAX_HEADER_BYTES = 16384  # cycle 750: total request-line+headers cap, pre-auth
MAX_PLAN_ID = 128  # cycle 758 (council 757): real ids are short slugs/uuids; uncapped ids poisoned the restart ledger + audit rotation
MAX_CACHE_KEY = 128  # cycle 759: same poison class in selector cache (proven below)
MAX_CACHE_ENTRIES = 256  # cycle 759: TTL 1h, every put needs a live bind; 256/hr is generous
MAX_CACHE_BYTES = 524288  # cycle 759 council: serialized ceiling, half the 1MiB load cap
MAX_CACHE_SCOPE = 256  # cycle 759 council: stored-field caps (label 160 aligns cache_get)
MAX_CACHE_TYPE = 64
# Cycle 760 (council 3/3 adopt-narrowed; 759 parked global scope
# cap consumed): identity fields scope/expect_text/expect_url/name
# were uncapped -- expect_text 250k cost 12.8s of per-line
# re-tokenization under plan_lock, scope 250k 2.5s/50 titles,
# name 200k 1.36s in validate alone, expect_url 200k embedded in
# guard JS. Caps refuse, never truncate (truncation changes match
# semantics); scanned lines/labels truncate at 160, so nothing
# matchable is lost. Cache scope stays 256 (759 byte math);
# cache_selector effective scope >256 refuses in validate instead
# of failing late at cache_put after bind.
MAX_SCOPE = 500
MAX_EXPECT_TEXT = 500
MAX_EXPECT_URL = 2048
MAX_NAME = 1024
MAX_NAME_COMPONENT = 255  # NTFS component limit
MAX_FIELD_BACKSTOP = 2048  # council 760: any other step string

ALLOWED_VERBS = {
    "wait_ms", "click_xy", "move", "click_cached", "cache_selector", "click_text",
    "type_paste", "key", "wait_for_text", "assert_text", "assert_absent",
    "snapshot_text", "snapshot_elements", "open_app", "close_app", "read_window",
    "cdp_health", "cdp_page_text", "cdp_click", "cdp_type", "ocr_text",
    "if_text", "read_file", "list_dir",
    "delete", "send", "submit",
}
DANGEROUS_VERBS = {"delete", "send", "submit"}
# Cycle 746 + council 3/3: step_intent gate covers every mutating
# verb, not only dangerous ones -- proven: audit swapped to a
# symlink mid-plan, then click_xy executed ok=True unaudited
# (flagged only after). cache_selector persists state steering
# later clicks (poisoned-target primitive); read_file disclosure
# is irreversible once returned.
# Cycle 747 + council 2-1 adopt-narrowed (Contrarian C/B dissent
# recorded): the parked sensitive reads disclosed the same way --
# proven snapshot_text/snapshot_elements/read_window/list_dir
# ok=True with content after a mid-plan audit swap, observe=text
# diff returned, audit_degraded flagged only after disclosure.
# Bulk-disclosure perception verbs are gated before capture (incl
# ocr/cdp_page_text before attempt, so enabling them cannot
# reopen the hole). Presence oracles (wait/assert/if_text) and
# wait_ms/cdp_health stay ungated: 1-bit, polling latency;
# plan_started records verbs only, so the oracle residual is a
# named pre-enable item (pinned audit-identity check / batch
# read-segment intent parked in the ready queue).
NON_IDEMPOTENT = {"click_xy", "click_cached", "click_text", "type_paste", "key",
                  "open_app", "close_app", "delete", "send", "submit",
                  "cdp_click", "cdp_type", "move"}  # council 679: retry
AUDIT_GATED_VERBS = NON_IDEMPOTENT | {
    "cache_selector", "read_file", "snapshot_text",
    "snapshot_elements", "read_window", "cdp_page_text",
    "ocr_text", "list_dir"}
                  # outwaits the activity guard / polls for a transient
                  # dialog; hover side-effects are not replayable.
# Cycle 674: open_app/close_app were missing here, so the
# Yassin-activity guard never applied to them -- with physical input
# 0.2s ago click_xy refused (yassin_active_on_pc) while close_app
# closed Notepad and open_app stole focus, both ok (proven).
# Launching/closing a window IS input to his desktop.
INPUT_VERBS = {"click_xy", "click_cached", "click_text", "type_paste", "key",
               "send", "submit", "cdp_click", "cdp_type", "move"}
# Cycle 679: move was in neither set -- blind SetCursorPos executed ok
# with physical input 0.2s earlier (Yassin possibly mid-drag: the move
# relocates his drag destination) while click_xy refused, and no
# own-input stamp meant a following click could false-refuse.
# Council 674: open/close are activity-GUARDED but must not mint an
# own-input record -- a slow launch would otherwise explain away
# Yassin's real typing during it and the next click would land.
ACTIVITY_GUARDED_VERBS = INPUT_VERBS | {"open_app", "close_app"}
# Cycle 680 + council 3/3: synthetic input interleaved with a held
# physical gesture. click_xy/click_cached/click_text executed ok
# while a mouse button was held still mid-drag (activity guard
# passes: age grows while held) -- backend click SetCursorPos
# relocates his drag and the synthetic UP releases it at the
# executor target (file/selection dropped there, target then
# activated). Same class: type_paste/key/send/submit (paste
# replaces the dragged selection, Enter confirms, Escape cancels),
# open_app (foreground theft changes the drop target), close_app
# (destroys drag source/target), cdp_click/cdp_type (2-1: DOM
# activation under a same-page drag). Read-only verbs
# (cache_selector, snapshots, asserts, reads, ocr, cdp_page_text)
# inject nothing and stay unguarded. Refusal is NOT waivable by
# override_activity/confirmed -- consent granted before the drag
# began is not consent to hijack it -- and never on_fail-skipped.
MOUSE_UP_GUARDED_VERBS = ACTIVITY_GUARDED_VERBS
# Cycle 684 + council 3/3: held physical modifier guard covered only
# `key` (683) -- proven type_paste/click_text/open_app executed ok
# with a modifier held (Ctrl+click = new tab/selection, Shift+Enter
# in send = newline not send, Alt+paste/click = menu/properties).
# Guard follows delivery semantics: verbs whose synthetic delivery
# meaning changes under a held modifier. move (hover only; drag-copy
# needs a button, already mouse-guarded), open_app/close_app
# (programmatic Popen/WM_CLOSE, semantics unchanged; close may be
# recovery) and cdp_* (pure DOM dispatch, no synthetic fallback --
# verified: keybd/mouse_event exist only in backend primitives)
# are exempt. Refusal not waivable, never on_fail-skipped; send/
# submit pre-Enter refusal is a distinct after-paste partial error
# so no caller blind-retries into a double paste.
MODIFIER_GUARDED_VERBS = {"click_xy", "click_cached", "click_text",
                          "type_paste", "key", "send", "submit"}
FORBIDDEN_KEYS = {"shell", "cmd", "command", "exec", "script", "exe", "url_exec"}
# Cycle 672 council: a typo'd safety flag (override_activty,
# dry_rnu, frist) was silently dropped and the plan ran with
# defaults the author did not intend. Unknown keys are refused;
# new fields are added here deliberately, never by accident.
PLAN_KEYS = {"plan_id", "steps", "limit", "scope", "deadline_s",
             "dry_run", "override_activity", "observe",
             "screenshot_on_failure"}
STEP_KEYS = {"verb", "scope", "confirmed", "on_fail", "retry", "app",
             "x", "y", "cache_key", "text", "expect_text", "selector",
             "expect_url", "vk", "ms", "timeout_s", "poll_s", "name",
             "then", "else", "first", "verify_payload", "expect_title"}
# Cycle 683 + council 3/3: character keys were blind text entry
# (proven: 'A'/digit/numpad/OEM period ok into a Sign-in/Password
# foreground, stale expect_text silently ignored) -- the type_paste
# hole of cycle 682, still open via key. The VK space was
# default-allow with enumerated blocks (676), which guarantees the
# next unlisted codepoint is the next cycle's defect (0xDF OEM_8,
# 0xE7 PACKET unicode composition, modifiers with zero legit use).
# Now default-deny: only the explicit allowlist below may be sent,
# and every allowed key except the persistent-state toggles carries
# destination identity (expect_text, runtime re-verified) -- blind
# Tab launders focus so the next gated paste lands on an unknown
# field, blind Escape/F2/F5/arrows act in whatever window is
# foreground, and confirmed-but-unbound Backspace/Delete spend
# consent in the wrong window. Residual, recorded honestly:
# expect_text binds the window, not the focused field or hotkey
# context (single-letter web shortcuts, dead-key composition state
# remain) -- same accepted limitation as paste/send (682).
TEXT_VK = (set(range(0x30, 0x3A))            # digits
           | set(range(0x41, 0x5B))          # letters
           | set(range(0x60, 0x70))          # numpad incl. operators
           | set(range(0xBA, 0xC3))          # OEM ;=,-./` + ABNT_C1/C2
           | set(range(0xDB, 0xE0))          # OEM [\]' + OEM_8 (0xDF)
           | {0xE2})                         # OEM_102 (<> on ISO)
TOGGLE_VK = {0x14, 0x90, 0x91}  # Caps/Num/Scroll: persistent state,
                # not window-bound; confirmed, no expect (council 683)
ALLOWED_VK = (TEXT_VK | TOGGLE_VK
              | {0x08, 0x09, 0x0D, 0x1B, 0x20,      # Bksp Tab Enter Esc Space
                 0x21, 0x22, 0x23, 0x24,            # PgUp PgDn End Home
                 0x25, 0x26, 0x27, 0x28,            # arrows
                 0x2D, 0x2E}                        # Insert Delete
              | (set(range(0x70, 0x7C)) - {0x79}))  # F1-F12 minus F10
                # (menu mode: a following letter fires a mnemonic)
# Cycle 676: Space/Backspace ran unconfirmed while their twins were
# gated. Council 683 adds Escape (blind modal cancel) and F5
# (refresh discards unsaved form state -- irreversible).
CONFIRMED_VK = {0x2E, 0x0D, 0x20, 0x08, 0x1B, 0x74, 0x2D} | TOGGLE_VK
EXPECT_VK = ALLOWED_VK - TOGGLE_VK


# Cycle 688 + council 3/3: a key valid for OTHER verbs was silently
# ignored on a verb that never consumes it (proven: click_text with
# expect_text naming an absent window clicked ok -- author believed
# destination identity was bound; type_paste+selector pasted;
# send+first/cache_key sent; assert_text+confirmed/vk ok; branch
# assert+x/y ok). Unknown keys (672) and first-on-cdp (673) were
# one-off patches of this class. Invariant: every accepted key must
# change validation/gating/targeting/execution for THAT verb, else
# refuse before any step. Table derived from consumption sites in
# _validate_step/_run_step_inner/run_plan, not intuition: scope only
# where a scope is read (not wait_ms/open/close/read_window/cdp_*/
# read_file/list_dir), confirmed only where it gates (not move --
# council 679 no hover gate; not cache_selector -- it granted
# nothing and was never stored, council 678; not open/close),
# first only click_text, verify_payload only send/submit.
# Metadata keys (note/label) stay refused by decision: inert keys
# are exactly the false-assurance class. click_text expect_text is
# the one foreign key converted to enforcement instead of refusal
# (council 688 contrarian: deleting a safety intent to satisfy the
# validator leaves an unbound click) -- window identity, opt-in.
_COMMON_KEYS = {"verb", "on_fail", "retry"}
_SCOPED = {"scope"}
STEP_ALLOWED_KEYS = {
    "wait_ms": {"ms"},
    "click_xy": _SCOPED | {"x", "y", "expect_text", "confirmed"},
    "move": _SCOPED | {"x", "y", "expect_text"},
    "cache_selector": _SCOPED | {"cache_key", "x", "y", "expect_text"},
    "click_cached": _SCOPED | {"cache_key", "expect_text", "confirmed"},
    "click_text": _SCOPED | {"text", "first", "confirmed", "expect_text"},
    "type_paste": _SCOPED | {"text", "expect_text", "confirmed"},
    "key": _SCOPED | {"vk", "expect_text", "confirmed"},
    "wait_for_text": _SCOPED | {"text", "timeout_s", "poll_s"},
    "assert_text": _SCOPED | {"text"},
    "assert_absent": _SCOPED | {"text"},
    "snapshot_text": _SCOPED,
    "snapshot_elements": _SCOPED,
    "open_app": {"app"},
    "close_app": {"app", "expect_title"},
    "read_window": {"app"},
    "cdp_health": set(),
    "cdp_page_text": {"expect_url"},
    "cdp_click": {"selector", "expect_url", "confirmed"},
    "cdp_type": {"selector", "text", "expect_url", "confirmed"},
    "ocr_text": _SCOPED,
    "if_text": _SCOPED | {"text", "then", "else"},
    "read_file": {"name"},
    "list_dir": {"name"},
    "delete": {"name", "confirmed"},
    "send": _SCOPED | {"text", "expect_text", "confirmed", "verify_payload"},
    "submit": _SCOPED | {"text", "expect_text", "confirmed", "verify_payload"},
}

APP_RECIPES = {
    "calculator": {"launch": "calc.exe", "title_hint": "Calculator", "closable": True},
    "notepad":    {"launch": "notepad.exe", "title_hint": "Notepad", "closable": True},
    "chrome_cdp": {"launch": None, "title_hint": "Chrome", "closable": False},
    "explorer":   {"launch": "explorer.exe", "title_hint": "File Explorer", "closable": True},
    "settings":   {"launch": None, "title_hint": "Settings", "closable": False},
}


# Cycle 742 + council 3/3 adopt-narrowed: state paths used plain
# open() -- a FIFO cache hung startup forever, a token.txt symlink
# returned a planted known token, a predictable "<state>.tmp"
# symlink truncated its victim on save/regenerate, and an audit
# symlink redirected appends into its victim (all proven). This is
# hang/link-escape containment, NOT a boundary against a state-dir
# writer (who can replace token.txt directly; ACL verification and
# Windows reparse completeness are parked to the ASUS gate).
# Final component only: a junctioned/redirected base dir itself is
# untouched, and cloud-placeholder reparse tags are not refused.
_REPARSE_LINK_TAGS = {0xA000000C, 0xA0000003}  # symlink, mount point

def _state_lstat(path, single_link=False):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("state_symlink")
    if getattr(st, "st_reparse_tag", 0) in _REPARSE_LINK_TAGS:
        raise ValueError("state_reparse_link")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("state_not_regular")
    if single_link and getattr(st, "st_nlink", 1) > 1:
        raise ValueError("state_hardlinked")
    return st

def _read_state_bytes(path, cap, single_link=False):
    """Bounded read of an internal state file: lstat fence before
    touching (FIFO/device never opened), O_NONBLOCK/O_NOFOLLOW where
    the platform has them, fstat regular + identity match on the
    handle. Raises on any refusal; callers keep 669/741 semantics."""
    st = _state_lstat(path, single_link=single_link)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("state_not_regular")
        if st.st_ino and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError("state_swapped")
        if single_link and getattr(fst, "st_nlink", 1) > 1:
            raise ValueError("state_hardlinked")
        chunks, left = [], cap + 1
        while left > 0:
            chunk = os.read(fd, min(65536, left))
            if not chunk:
                break
            chunks.append(chunk); left -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)

def _atomic_write_text(path, text):
    """Unique exclusive tmp in the destination dir + os.replace:
    a pre-planted predictable "<path>.tmp" link is never followed,
    and replace swaps a destination symlink itself, not its target.
    mkstemp creates 0600. Tmp is cleaned up on failure."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".bimo-tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class PlanError(ValueError):
    # Cycle 687 + council 3/3: on_fail="skip" is consent to tolerate
    # an absent expected state (a probe answering "no"), never consent
    # to tolerate a failed identity/safety check. Errors carry their
    # category from the raise site; only category="probe" may skip.
    # Default is "refusal" -- fail closed, so a new verb/error code
    # inherits non-skippable instead of leaking through an enumerative
    # list in run_plan (the list missed click_text dangerous/ambiguous
    # exactly that way, proven ok=True after a refused dangerous click).
    def __init__(self, msg, category="refusal"):
        super().__init__(msg)
        self.category = category


# Cycle 681 + council 3/3: vacuity is measured on visible content --
# zero-width characters are not payload and not identity.
_ZERO_WIDTH = ("\u200b\u200c\u200d\ufeff\u00ad\u200e\u200f\u202a\u202b\u202c"
               "\u202d\u202e\u2066\u2067\u2068\u2069"
               # Cycle 689 council: rendered-blank format chars the
               # first list missed -- word joiner, Arabic letter mark,
               # combining grapheme joiner, Mongolian vowel separator,
               # braille blank, hangul fillers. None is payload or
               # identity; a needle of only these is blank.
               "\u2060\u061c\u034f\u180e\u2800\u3164\uffa0")


def _visible(text):
    return "".join(c for c in str(text) if c not in _ZERO_WIDTH).strip()


def _identity_len(text):
    """Cycle 691 + council: identity strength counts base characters
    only. The point-bound verbs measured len(strip()) while siblings
    measured len(_visible()) -- proven: element "A" clicked ok with
    expect_text "a\u200b\u200b" (visible 1) and "a\u0301\u0301"
    (combining marks tokenize away in _label_identity), "OK" with
    "ok\u200b" (visible 2). Zero-width, combining marks (Mn/Me,
    incl. variation selectors and Arabic/French diacritics) and
    surrounding space are padding, never identity; base letters of
    a diacritic-bearing label still count (حفظ / été decomposed)."""
    # Council 691: punctuation/space/tag padding is the same defect
    # in another alphabet -- "ok!", "a b", "a!!" reached 3 while
    # tokenizing to {ok}/{a}. Only letters/digits are identity.
    # Accepted cost (pre-existing floor): OK/Go/تم, 2-char CJK words
    # and symbol labels cannot be expect_text; click_text exact
    # label binding remains their route.
    return sum(1 for c in _strip_marks(_visible(text))
               if unicodedata.category(c)[0] in "LN")


def _strip_marks(text):
    """Cycle 691: one mark/zero-width normalization for identity.
    _label_tokens kept combining marks inside Arabic tokens, so
    _dangerous_label("حَذْف") and ("de\u0301lete") were False and
    click_xy clicked a diacritic Delete label unconfirmed (proven),
    while legit expect "حَفْظ" mismatched label "حفظ". NFKD folds
    precomposed/presentation forms before marks are stripped, so
    été tokenizes as ete instead of collapsing to {t}."""
    # Cycle 695: decimal-digit script is presentation, not numeric
    # identity -- "123" did not match "١٢٣" (proven), so
    # assert_absent("123") passed with ١٢٣ on screen (false-absent
    # laundering) and expect "123" failed against it. Fold every
    # Nd digit to ASCII here, the one normalization all identity
    # routes share (council 695 3/3). Digit-by-digit, never value:
    # 007 stays != 7. This adds no No/Nl folding (Ⅻ stays Ⅻ);
    # NFKD compat forms (², ①) were already folded before 695.
    # Distinct-object risk (Report123 vs Report١٢٣ coexisting) is
    # carried by click_text ambiguity refusal + exact precedence
    # under first=true, not by keeping scripts apart here.
    out = []
    for c in unicodedata.normalize("NFKD", str(text)):
        cat = unicodedata.category(c)
        if c in _ZERO_WIDTH or c == "\u0640" or cat in ("Mn", "Me"):
            continue
        if cat == "Nd":
            c = str(unicodedata.decimal(c))
        out.append(c)
    return "".join(out)


# Cycle 736 + council 2-1 (C park dissent recorded): named-scope
# identity was substring -- scope "Alice" unique-matched foreground
# "Malice - Chat", "b" matched "Bob - Chat", "Alice" matched
# "Alice Smith - Chat" (proven), so a send verified+delivered to a
# uniquely wrong window. Scope now equals the whole title or a whole
# spaced-separator segment. This is TITLE identity only, never
# anti-spoofing/recipient identity: "Draft - Notepad - Chrome"
# segment-matches scope "notepad" by design; app intent composes
# with cycle-735 process identity. Bare hyphens never split
# (Mary-Jane stays one segment); unread-count decoration at segment
# edges is presentation, stripped; no minimum length (segment
# equality already kills "b" -> "Bob").
_SCOPE_SEP_RE = re.compile(r"\s+[-\u2013\u2014|\u00b7\u2022]\s+")
_SCOPE_COUNT_RE = re.compile(r"^(?:\(\d+\)|\[\d+\])\s+|\s+(?:\(\d+\)|\[\d+\])$")


def _scope_norm(text):
    return " ".join(_strip_marks(text).casefold().split())


def _title_matches_scope(title, scope):
    sc = _SCOPE_COUNT_RE.sub("", _scope_norm(scope)).strip()
    if not sc:
        return False
    whole = _scope_norm(title)
    if whole == sc or _SCOPE_COUNT_RE.sub("", whole).strip() == sc:
        return True
    return any(_SCOPE_COUNT_RE.sub("", seg).strip() == sc
               for seg in _SCOPE_SEP_RE.split(whole))


# Cycle 690 + council 3/3: one text-hygiene predicate for every
# text-entry verb. type_paste closed this class in 675/682 but
# send/submit/cdp_type never inherited it -- proven: send pasted
# "hi\tthere" and pressed Enter (pasted tab can move focus, so
# Enter lands past the verified destination), ESC and bidi
# overrides passed as invisible content alteration, cdp_type
# blank text was clear-field deletion smuggled as insertion.
# Forbidden: C0, DEL, C1, bidi overrides/isolates. Explicitly
# allowed (test-locked): ZWJ/ZWNJ, LRM/RLM marks, combining
# marks/diacritics, variation selectors, emoji sequences --
# ordinary Arabic/French text must pass unchanged. No confirmed
# override: confirmed authorizes a known destination/content,
# it does not make invisible alteration safe.
_BIDI_FORBIDDEN = ("\u202a\u202b\u202c\u202d\u202e"
                   "\u2066\u2067\u2068\u2069")


def _has_forbidden_control(text, allow=""):
    return any(c not in allow and (
        ord(c) < 0x20 or ord(c) == 0x7f
        or 0x80 <= ord(c) <= 0x9f
        or c in _BIDI_FORBIDDEN) for c in str(text))


# Cycle 693 + council 3/3: _expect was the last raw-substring
# identity -- send expect "save" DELIVERED under only "Do not
# save", type_paste pasted under "Unsaved changes" (proven), while
# assert "calculator"/"حفظ" failed vs "Calculator"/"حَفْظ". One
# text-identity predicate for _expect/assert/wait/if: needle's
# ordered token/digit sequence occurring contiguously in one
# clause of a scanned line (substring lifted to the token
# alphabet -- set-subset was rejected by council as weaker than
# substring for multi-token needles), case/diacritic folded via
# _strip_marks+casefold. An occurrence is vetoed by a negation
# token in its local window (<=3 before, 1 after, same clause);
# any unvetoed occurrence is present, so "do not save" matches
# "Do not save changes" and "save" matches "Do not close. Save
# copy". Payload verification stays raw: content, not identity.
_NEGATION_TOKENS = {
    "not", "no", "never", "dont", "don", "without", "cannot",
    "unable", "disabled", "unavailable", "avoid", "forbidden",
    "pas", "ne", "non", "jamais", "sans", "aucun", "interdit",
    "eviter",
    "لا", "لن", "لم", "عدم", "بدون", "مش", "موش", "بلا", "ممنوع",
}


# Cycle 696 + council 3/3: grouped numbers were not identity --
# "1234" vs "1,234"/"1 234"/"١٬٢٣٤" False both ways (proven), so
# assert_absent("1234") passed with 1,234 on screen. Asymmetric
# join (all three advisors): absence over-matches safely (abort),
# action identity must not -- in MA/FR locale 1,234 is a decimal,
# 1.234 a version, 1_234 an identifier, "1 234" two fields.
# Action joins only unambiguous grouping: Arabic ٬, typographic
# spaces (NBSP/narrow/thin, pre-marked to ٬ before NFKD erases the
# distinction from plain space), apostrophe, comma chains >=2
# (decimal impossible), and both-separator forms (1,234.56 /
# 1.234,56) where grouping vs decimal is unambiguous. Dot chains
# never join action-side (version/IP). Absent-side joins every
# separator. Strict shape: first group 1-3 digits (no leading
# zero action-side: 0,123 is decimal), later groups exactly 3,
# one consistent separator; Indian grouping deferred (council).
# Joining is concatenation only: 007 != 7, tail 1234.50 != 1234.5.
# Cycle 698 + council 3/3: curly apostrophe 1’234 (Swiss) joins
# both sides like straight '; prime 1′234 (feet/arcminutes) and
# figure/math spaces U+2007/U+205F are absent-only pending
# real-screen samples (contrarian fence). Every other Unicode
# space (U+2000-200A, U+3000) NFKD-folds to plain space, so the
# absent plain-space join below covers it; action refuses it.
_GROUP_ACTION = "\u066c'\u2019"
_GROUP_ABSENT = "\u066c'\u2019\u2032 ,._"
_TYPO_SPACES = "\u00a0\u202f\u2009"


def _mark_typo_spaces(text):
    for c in _TYPO_SPACES:
        text = text.replace(c, "\u066c")
    return text


def _join_grouped(t, absent=False):
    # Both-separator decimal form first: grouping sep != decimal
    # sep disambiguates (1,234.56 / 1.234,56 / 1 234,56 absent or
    # typographic-space action form already marked ٬).
    def _both(m):
        head, tail = m.group(1), m.group(2)
        sep = next(c for c in head if not c.isdigit())
        if sep == tail[0]:
            return m.group(0)
        if not absent and head.startswith("0"):
            return m.group(0)
        return head.replace(sep, "") + tail
    # Cycle 698: absent guards relax to (?<!\d) only -- any
    # plausible sub-parse joins (over-match aborts safely);
    # action keeps whole-token guards (false join = wrong click).
    # The old absent lookbehind (?<![\d ]) blocked every
    # plain-space group preceded by a word+space, so
    # assert_absent("1234", "المجموع 1 234 درهم") laundered
    # (proven; bare "1 234" masked it in tests).
    # (Comma-chain lookbehind stays both sides: a sub-parse
    # inside a comma chain would destroy the longer Indian /
    # western parse -- superset invariant beats sub-parse there.)
    lb = r"(?<![\d,])"
    t = re.sub(lb + r"(\d{1,3}(?:[,.\u066c ]\d{3})+)([.,]\d+)(?!\d)",
               _both, t)
    # Cycle 697 + council 3/3: Indian grouping (1,23,456 /
    # 12,34,567) was not identity either side -- assert_absent
    # laundered. >=2 commas cannot be a decimal, same class as
    # the western comma chain, so both sides join. Strict shape
    # first 1-2 / middles exactly 2 / last exactly 3, whole
    # token (no partial join in malformed longer chains,
    # hybrids refused), leading zero action-refused, dot tail
    # only (1,23,456.78; comma tail is a list, not a decimal).
    # Contrarian dissent (bare Indian = field list) recorded.
    t = re.sub(lb + r"(\d{1,2}(?:,\d{2})+,\d{3})(\.\d+)(?!\d)",
               lambda m: m.group(0) if (not absent
                                        and m.group(1).startswith("0"))
               else m.group(1).replace(",", "") + m.group(2), t)
    seps = _GROUP_ABSENT if absent else _GROUP_ACTION
    for sep in seps:
        s = re.escape(sep)
        # Comma action-side: chain of >=2 only (single = decimal).
        reps = "{2,}" if (sep == "," and not absent) else "+"
        if absent:
            # Sub-parse join: "2026 1 234" / "1 234 56" still
            # block assert_absent("1234"); group shape stays
            # strict, so "1 234 56" never yields 123456.
            alb = r"(?<!\d)" if sep == " " else r"(?<![\d" + s + r"])"
            pat = (alb + r"(\d{1,3}(?:"
                   + s + r"\d{3})" + reps + r")(?!\d)")
        else:
            pat = (r"(?<![\d" + s + r"])(\d{1,3}(?:"
                   + s + r"\d{3})" + reps + r")(?![\d]|" + s + r"\d)")

        def _join(m, sep=sep):
            if not absent and m.group(1).startswith("0"):
                return m.group(0)
            joined = m.group(1).replace(sep, "")
            # Cycle 724: single ./, group also reads as a
            # decimal (0.125 grouped 0125 hid 1/8; the old
            # vacuous skip masked it). Dual-emit decimal.
            if absent and sep in ".," \
                    and m.group(1).count(sep) == 1:
                head, tail = m.group(1).split(sep)
                return joined + " v%sd%s " % (head, tail)
            return joined
        t = re.sub(pat, _join, t)
    if not absent:
        # Comma chain handled above via _GROUP_ACTION exclusion:
        # run it explicitly (sep not in action set for singles).
        pat = r"(?<![\d,])(\d{1,3}(?:,\d{3}){2,})(?![\d]|,\d)"
        t = re.sub(pat, lambda m: m.group(0) if m.group(1).startswith("0")
                   else m.group(1).replace(",", ""), t)
    # Indian chain, both sides (697, see above); absent
    # sub-parse guards per 698.
    pat = (r"(?<![\d,])(\d{1,2}(?:,\d{2})+,\d{3})(?!\d)" if absent
           else r"(?<![\d,])(\d{1,2}(?:,\d{2})+,\d{3})(?![\d]|,\d)")
    t = re.sub(pat, lambda m: m.group(0) if (not absent
                                             and m.group(1).startswith("0"))
               else m.group(1).replace(",", ""), t)
    return t


# Cycle 699 + council 3/3: sign/affix was punctuation to the
# tokenizer -- "balance -500" matched "balance 500" both ways
# (proven), رصيد -500 likewise, +5/50%/$500/(500)/500- all
# collapsed to bare. Value-changing affixes are identity.
# Action: exact affixed token (U+2212 = ASCII minus, currency
# position/spacing normalized, en/em dash and spaced sign are
# ambiguous "?500" matching only themselves, hyphens between
# digits stay separators: ranges/dates/phones invent no sign).
# Absent: directional -- bare needle finds every variant,
# specific needle (-500/$500/50%) finds its own class incl.
# accounting (500)/500- for negative, never bare/opposite.
# Superset of action by construction. Parked: word units,
# magnitude suffixes, finance-mode accounting equivalence.
_CURRENCY = "$\u20ac\u00a3\u00a5\u20b9\u20bd\u00a2\u20a9"
_SIGN_PREV_OK = " \t([{<:;=,\"'"


def _affixed_token(t, m):
    core, i, j = m.group(0), m.start(), m.end()
    # Cycle 700: digit+letter cores (500K, 500DH) dropped their
    # sign/currency/paren affixes -- "$500K" matched "500K" and
    # "-500K" matched "500K" action-side (proven). Affixes bind
    # to any digit-led core; the letter suffix stays raw/exact.
    if not re.match(r"^(?:0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|v?\d+(?:r\d+q\d+|d\d+|f\d+)?|\d+e\d+)[^\W\d_]*$", core):
        return core
    before = t[:i]
    after = t[j:]
    affix = ""
    # Suffix percent/currency, adjacent or one space (FR "50 %").
    sm = re.match(r" ?([%\u066a" + _CURRENCY + r"])", after)
    if sm and not (sm.group(0).startswith(" ")
                   and sm.group(1) in _CURRENCY
                   and re.match(r" ?[" + _CURRENCY + r"] ?\d", after)):
        affix = "%" if sm.group(1) in "%\u066a" else sm.group(1)
        after = after[sm.end():]
    # Prefix percent/currency, adjacent or one space ("$ 500").
    pm = re.search(r"([%\u066a" + _CURRENCY + r"]) ?$", before)
    if pm and not affix:
        affix = "%" if pm.group(1) in "%\u066a" else pm.group(1)
        before = before[:pm.start()]
    sign = ""
    # Parenthesized "(500)" / "($500)" / "(500$)": accounting-
    # ambiguous, distinct from both bare and -500 action-side.
    if before.endswith("(") and after.startswith(")"):
        return "(" + core + affix + ")"
    # Sign adjacent to core or to its currency prefix ("-$500"
    # handled: prefix strip left "-"; "$-500": core's own '-').
    if before and before[-1] in "+-":
        prev = before[-2] if len(before) > 1 else ""
        if prev == "" or prev in _SIGN_PREV_OK or prev in _CURRENCY:
            sign = before[-1]
        elif prev.isdigit():
            sign = ""          # range/date/phone separator
        else:
            sign = "?"         # x-500, --500: ambiguous
    elif before and before[-1] in "\u2013\u2014":
        sign = "?"             # en/em dash is never a sign
    elif re.search(r"(?:^|[\s(\[{<:;=,\"'])[+\-\u2013\u2014] $",
                   before):
        sign = "?"             # spaced sign / bullet / subtraction
    # Trailing minus "500-" (not range "500-600").
    trail = ""
    if not sign and after.startswith("-") and \
            not re.match(r"-[\w]", after):
        trail = "-"
    return sign + core + affix + trail


def _absent_decode_once(raw):
    """Cycle 717 + council 2-1 (contrarian C park dissent:
    rendered-text argument, deterministic false-abort
    lockout on code/URL/log screens named). Encoded forms
    laundered assert_absent: HTML numeric refs, percent-
    encoding and unicode/hex escapes of 500 all passed falsely
    (proven). Absent-only decode, bounded 2 passes by
    caller; malformed stays literal, never raises;
    decoded controls/format chars become separators."""
    def _char(cp):
        if cp <= 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
            return None
        ch = chr(cp)
        if ch.isprintable() or ch in " \t\n\r":
            return ch
        return " "
    def _html(m):
        body = m.group(1)
        cp = int(body[1:], 16) if body[:1] in "xX" \
            else int(body, 10)
        ch = _char(cp)
        return ch if ch is not None else m.group(0)
    raw = re.sub(r"&#([xX][0-9a-fA-F]{1,6}|[0-9]{1,7});",
                 _html, raw)
    raw = re.sub(r"&(nbsp|Tab|NewLine);", " ", raw)
    def _pct(m):
        try:
            dec = bytes(int(h, 16) for h in
                        re.findall(r"%([0-9a-fA-F]{2})",
                                   m.group(0))).decode("utf-8")
        except (UnicodeDecodeError, ValueError):
            return m.group(0)
        return "".join(c if (c.isprintable()
                             or c in " \t\n\r") else " "
                       for c in dec)
    raw = re.sub(r"(?:%[0-9a-fA-F]{2})+", _pct, raw)
    def _esc(m):
        body = m.group(1) or m.group(2) or m.group(3)
        cp = int(body, 16)
        ch = _char(cp)
        return ch if ch is not None else m.group(0)
    raw = re.sub(r"\\u\{([0-9a-fA-F]{1,6})\}"
                 r"|\\u([0-9a-fA-F]{4})"
                 r"|\\x([0-9a-fA-F]{2})", _esc, raw)
    # Cycle 722 + council 2-1 (A+B adopt narrowed; C park
    # base64/morse dissent recorded: short-token collision
    # in hashes, punctuation formatting). Base64/morse
    # laundered assert_absent -- 500 vs "NTAw", 500 vs
    # "..... ----- -----", 80 vs "---.." (proven).
    # Base64: standalone token only (never substring of a
    # longer identifier), canonical re-encode, printable
    # decode, strong signal (digit/+/=/mixed case) so
    # ordinary words never emit; decoded emitted alongside
    # original. Morse: whole run of 1-5 symbol groups,
    # digit groups exactly 5 or decoded number-lexicon
    # word, longest group >=3 (ellipsis/hyphen-list
    # guard); decoded emitted alongside. Absent-only.
    # Cycle 723 + council 2-1 (A+B adopt narrowed; C park
    # dissent recorded: JWT/ID false-abort liveness, no
    # incidence, treadmill). Base64url/unpadded laundered
    # assert_absent -- 50 vs "NTA", 5000 vs "NTAwMA", 500
    # vs "Pz8_NTAw" (proven; padded/standard forms matched).
    # Same guards plus: mixed std/url alphabets rejected,
    # len%4==1 rejected, canonical re-encode in the exact
    # detected form (alphabet + padded/unpadded, so
    # non-canonical trailing bits never emit), body >=3
    # (2-char single-byte forms parked: collision), weak
    # tokens emit only when decoded text carries a digit
    # (ordinary 3-letter words stay prose). Absent-only.
    def _b64(m):
        tok = m.group(0)
        body = tok.rstrip("=")
        pad = len(tok) - len(body)
        if len(body) < 3 or not any(
                c.isalpha() for c in body):
            return tok
        std = "+" in body or "/" in body
        url = "-" in body or "_" in body
        if std and url:
            return tok
        if pad:
            if len(tok) % 4 or pad > 2:
                return tok
        elif len(body) % 4 == 1:
            return tok
        try:
            dec = base64.b64decode(
                body + "=" * (-len(body) % 4),
                altchars=b"-_" if url else None,
                validate=True)
            enc = (base64.urlsafe_b64encode(dec)
                   if url else
                   base64.b64encode(dec)).decode()
            if (enc if pad else enc.rstrip("=")) != tok:
                return tok
            text = dec.decode("utf-8")
        except Exception:
            return tok
        if not text or len(text) > 48 or not any(
                c.isalnum() for c in text) or not all(
                c.isprintable() or c in " \t" for c in text):
            return tok
        if not (any(c.isdigit() for c in tok)
                or "+" in tok or "/" in tok or "=" in tok
                or url
                or (any(c.islower() for c in tok)
                    and any(c.isupper() for c in tok))
                or any(c.isdigit() for c in text)):
            return tok
        if m.string[m.end():].startswith(" " + text):
            return tok  # second decode pass: idempotent
        return tok + " " + text
    raw = re.sub(r"(?<![A-Za-z0-9+/=_-])"
                 r"[A-Za-z0-9+/_-]{3,64}={0,2}"
                 r"(?![A-Za-z0-9+/=_-])", _b64, raw)
    _morse = {".-": "a", "-...": "b", "-.-.": "c",
              "-..": "d", ".": "e", "..-.": "f",
              "--.": "g", "....": "h", "..": "i",
              ".---": "j", "-.-": "k", ".-..": "l",
              "--": "m", "-.": "n", "---": "o",
              ".--.": "p", "--.-": "q", ".-.": "r",
              "...": "s", "-": "t", "..-": "u",
              "...-": "v", ".--": "w", "-..-": "x",
              "-.--": "y", "--..": "z",
              ".----": "1", "..---": "2", "...--": "3",
              "....-": "4", ".....": "5", "-....": "6",
              "--...": "7", "---..": "8", "----.": "9",
              "-----": "0"}
    _morse_words = {"zero", "one", "two", "three", "four",
                    "five", "six", "seven", "eight", "nine",
                    "ten", "eleven", "twelve", "thirteen",
                    "fourteen", "fifteen", "sixteen",
                    "seventeen", "eighteen", "nineteen",
                    "twenty", "thirty", "forty", "fifty",
                    "sixty", "seventy", "eighty", "ninety",
                    "hundred", "thousand", "million"}
    def _morse_run(m):
        groups = re.split(r"[ /]+", m.group(0))
        if len(groups) > 16 or max(
                len(g) for g in groups) < 3 or any(
                g not in _morse for g in groups):
            return m.group(0)
        dec = "".join(_morse[g] for g in groups)
        if dec.isdigit() or dec in _morse_words:
            if m.string[m.end():].startswith(" " + dec):
                return m.group(0)
            return m.group(0) + " " + dec
        return m.group(0)
    raw = re.sub(r"(?<![\w.\-])[.\-]{1,5}"
                 r"(?:[ /]+[.\-]{1,5})*(?![\w.\-])",
                 _morse_run, raw)
    # Cycle 725 + council 2-1 adopt-narrowed (A+B; C park
    # dissent recorded: treadmill, union false-abort,
    # shadow-first demanded). Hex-ascii / rot13 / reversed
    # laundered assert_absent -- 500 vs "353030", five
    # hundred vs "svir uhaqerq" / "derdnuh evif" (proven).
    # Hex: standalone even token >=6, never #-prefixed
    # (colour codes), whole decode digits or lexicon
    # words only. Rot13/reversed: emit only when decoded
    # token is in the closed number/danger lexicon with
    # length >=4 (bar->one, net->ten excluded by length);
    # reversed runs emit in reversed order (whole-phrase
    # reversal). Digit reversal parked (005 is literal).
    # Custom-needle tokens parked (decode has no needle).
    # Emitted alongside original; absent-only.
    _lex725 = {w for w in _NUM_WORDS
               if w.isascii() and w.isalpha()
               and len(w) >= 4} | {
        "delete", "remove", "discard", "submit", "send"}
    def _hex725(m):
        tok = m.group(0)
        if len(tok) % 2:
            return tok
        try:
            text = bytes.fromhex(tok).decode("ascii")
        except Exception:
            return tok
        words = text.lower().split()
        if not (text.isdigit() or (words and all(
                w in _lex725 for w in words))):
            return tok
        if m.string[m.end():].startswith(" " + text):
            return tok
        return tok + " " + text
    raw = re.sub(r"(?<![0-9A-Za-z#])[0-9a-fA-F]{6,64}"
                 r"(?![0-9A-Za-z])", _hex725, raw)
    def _rot13(w):
        return "".join(
            chr((ord(c) - base + 13) % 26 + base)
            if c.isalpha() and c.isascii() else c
            for c in w
            for base in [97 if c.islower() else 65])
    def _rot725(m):
        tok = m.group(0)
        dec = _rot13(tok).lower()
        if dec not in _lex725 or tok.lower() in _lex725:
            return tok
        if m.string[m.end():].startswith(" " + dec):
            return tok
        return tok + " " + dec
    raw = re.sub(r"(?<![A-Za-z])[A-Za-z]{4,32}"
                 r"(?![A-Za-z])", _rot725, raw)
    # Reversed runs: consecutive tokens whose reversal is
    # in the lexicon emit decoded in reversed order.
    _toks = list(re.finditer(r"[A-Za-z]{4,32}", raw))
    if _toks:
        out, pos, i = [], 0, 0
        while i < len(_toks):
            if (_toks[i].group(0)[::-1].lower()
                    not in _lex725):
                i += 1
                continue
            j = i
            while (j + 1 < len(_toks)
                   and raw[_toks[j].end():
                           _toks[j + 1].start()] == " "
                   and _toks[j + 1].group(0)[::-1].lower()
                   in _lex725):
                j += 1
            run = _toks[i:j + 1]
            if all(t.group(0)[::-1].lower() in _lex725
                   and t.group(0).lower() not in _lex725
                   for t in run):
                dec = " ".join(
                    t.group(0)[::-1].lower()
                    for t in reversed(run))
                end = run[-1].end()
                out.append(raw[pos:end])
                if not raw[end:].startswith(" " + dec):
                    out.append(" " + dec)
                pos = end
            i = j + 1
        out.append(raw[pos:])
        raw = "".join(out)
    # Cycle 726 + council 2-1 adopt-narrowed (A+B; C park
    # all + counter dissent recorded, counter built below
    # as shadow; atbash parked 2-1, digit reversal no-abort
    # consensus). Direct-read forms laundered assert_absent:
    # Cyrillic homoglyph 5\u041e\u041e vs 500, leet f1v3
    # hundr3d / d3l3t3 vs five hundred / delete (proven).
    # Homoglyph numeric: token with >=1 ASCII digit, every
    # other char a digit confusable (Cyrillic/Latin O->0,
    # l/I->1); mixed-script alpha token whose Cyrillic
    # skeleton is in the closed lexicon (pure Cyrillic
    # stays prose/shadow). Leet: mixed letter+leet token,
    # exact lexicon match only, >=2 subs under 6 chars,
    # 1->{i,l} branching capped at 3. Absent-only, emitted
    # alongside original, idempotent.
    _homo_num = {"\u041e": "0", "\u043e": "0", "O": "0",
                 "o": "0", "l": "1", "I": "1"}
    def _homo725(m):
        tok = m.group(0)
        if not any(c.isdigit() and c.isascii()
                   for c in tok):
            return tok
        dec = "".join(_homo_num.get(c, c) for c in tok)
        if dec == tok or not dec.isdigit():
            return tok
        # v-token: a bare emitted number glues with a
        # following unit (5OO dh -> v500500dh, regression
        # caught by cycle706 test).
        emit = "v" + dec
        if m.string[:m.start()].endswith("(") and \
                m.string[m.end():].startswith(")"):
            emit = "(" + emit + ")"
        if m.string[m.end():].startswith(" " + emit):
            return tok
        return tok + " " + emit
    raw = re.sub(r"(?<![0-9A-Za-z\u0400-\u04ff])"
                 r"[0-9OoIl\u041e\u043e]{2,32}"
                 r"(?![0-9A-Za-z\u0400-\u04ff])",
                 _homo725, raw)
    _cyr_skel = {"\u0430": "a", "\u0435": "e",
                 "\u043e": "o", "\u0440": "p",
                 "\u0441": "c", "\u0445": "x",
                 "\u0443": "y", "\u0410": "a",
                 "\u0412": "b", "\u0415": "e",
                 "\u041a": "k", "\u041c": "m",
                 "\u041d": "h", "\u041e": "o",
                 "\u0420": "p", "\u0421": "c",
                 "\u0422": "t", "\u0425": "x"}
    def _skel726(m):
        tok = m.group(0)
        if not (any("\u0400" <= c <= "\u04ff"
                    for c in tok)
                and any(c.isascii() and c.isalpha()
                        for c in tok)):
            return tok
        dec = "".join(_cyr_skel.get(c, c)
                      for c in tok).lower()
        if dec not in _lex725 or tok.lower() in _lex725:
            return tok
        if m.string[m.end():].startswith(" " + dec):
            return tok
        return tok + " " + dec
    raw = re.sub(r"(?<![A-Za-z\u0400-\u04ff])"
                 r"[A-Za-z\u0400-\u04ff]{4,32}"
                 r"(?![A-Za-z\u0400-\u04ff])",
                 _skel726, raw)
    _leet726 = {"0": "o", "3": "e", "4": "a", "5": "s",
                "7": "t", "8": "b", "@": "a", "$": "s"}
    def _leet(m):
        tok = m.group(0)
        subs = [c for c in tok if c in _leet726
                or c == "1"]
        if not subs or not any(
                c.isalpha() and c.isascii() for c in tok):
            return tok
        if len(tok) < 6 and len(subs) < 2:
            return tok
        if tok.count("1") > 3:
            return tok
        variants = [""]
        for c in tok.lower():
            opts = ("i", "l") if c == "1" else (
                _leet726.get(c, c),)
            variants = [v + o for v in variants
                        for o in opts]
        hits = [v for v in variants if v in _lex725]
        if not hits:
            return tok
        dec = hits[0]
        if m.string[m.end():].startswith(" " + dec):
            return tok
        return tok + " " + dec
    raw = re.sub(r"(?<![A-Za-z0-9@$])[A-Za-z0-9@$]{4,32}"
                 r"(?![A-Za-z0-9@$])", _leet, raw)
    # Sub-3 digit grouping: 5_00 / 5'00 are 500 (5_000
    # already matched); separator flanked by digits only.
    prev = None
    while prev != raw:
        prev = raw
        raw = re.sub(r"(?<=\d)[_'](?=\d)", "", raw)
    return raw


def _shadow_would_abort(text):
    """Cycle 726 + council (all three advisors): parked
    transforms measured, never aborting. Digit reversal
    (005) and atbash (wvovgv) would-have-aborted counts by
    class only -- no raw span retained. Consumer: re-gate
    / next identity cycle promotion decision; a class
    with no corpus data in two cycles is dropped."""
    lex = {w for w in _NUM_WORDS
           if w.isascii() and w.isalpha()
           and len(w) >= 4} | {
        "delete", "remove", "discard", "submit", "send"}
    counts = {"digit_reversal": 0, "atbash": 0,
              "single_roman": 0}
    # Cycle 727: standalone single ASCII Roman letters
    # no longer abort (structural false-abort); count
    # them shadow-only so a future context rule has
    # corpus data. Class count only, no raw span.
    counts["single_roman"] = len(re.findall(
        r"(?<![\w])[IVXLCDM](?![\w])", str(text)))
    for tok in re.findall(r"[0-9]{3,32}", str(text)):
        rev = tok[::-1]
        if rev != tok and not rev.startswith("0"):
            counts["digit_reversal"] += 1
    for tok in re.findall(r"[A-Za-z]{4,32}", str(text)):
        dec = "".join(
            chr((25 - (ord(c.lower()) - 97)) + 97)
            for c in tok)
        if dec in lex and tok.lower() not in lex:
            counts["atbash"] += 1
    return counts


def _ordered_tokens(text, absent=False):
    raw = str(text)
    if absent:
        # Cycle 717: bounded decode (double-encoding
        # included, deeper nesting parked residual).
        for _ in range(2):
            dec = _absent_decode_once(raw)
            if dec == raw:
                break
            raw = dec
        # Mark superscript exponent runs before NFKD folds
        # 10\u00b2 to 102 (702 council: parse before normalize).
        raw = re.sub("[" + "".join(_SUPER) + "]+",
                     lambda m: "^" + "".join(_SUPER[c]
                                             for c in m.group(0)),
                     raw)
        # Mark vulgar glyphs before NFKD folds 1½ to 11⁄2
        # (improper 11/2): absent 1½ is mixed 1 + 1/2 (703).
        for glyph, (num, den) in _VULGAR.items():
            raw = raw.replace(glyph, " %df%d " % (num, den))
        # Cycle 706: enclosed digits NFKD folds only some
        # (①-⑨ yes, ⓹/⓵/❺ no) so ⓹⓪⓪ laundered 500;
        # fold single-digit enclosed glyphs in place so
        # sequences concatenate and compose (⓹⓪⓪+1).
        for glyph, digit in _ENCLOSED_DIGITS.items():
            raw = raw.replace(glyph, digit)
        # Cycle 708: keycap sequences (5 + VS16 + U+20E3)
        # laundered digit sequences; strip the keycap mark
        # so the plain digits concatenate (council A1+A3).
        raw = re.sub(r"(\d)\ufe0f?\u20e3", r"\1", raw)
        # Cycle 708: byte units laundered assert_absent --
        # 512 vs 0.5KiB, 1024 vs 1KiB, 1000 vs 1KB all
        # passed falsely (proven). Pre-casefold: case is
        # evidence (1kb = kilobits, parked residual).
        # KiB family exact 1024^n; KB family dual-emits
        # 1000^n and 1024^n (ambiguity blocks, council
        # 708 A1 over A3 single-convention; A2 park
        # dissent recorded). Integral results only.
        # Cycle 709 + council 3/3 majority-narrowed: bits
        # native-dimension only (1kbit -> 1000, 1Kibit ->
        # 1024; lowercase 1kb common-denominator 1000 only,
        # A2 park-kb dissent recorded; cross-dimension
        # 8000 vs 1kb / 125 vs 1kbit parked 3/3), spelled
        # units (1/one kibibyte, kilobyte dual-emit),
        # non-integral exact finite decimal <=6dp
        # (0.1KiB -> 512f5, no rounded neighbours).
        _word_coef = {"a": 1, "an": 1, "one": 1, "two": 2,
                      "three": 3, "four": 4, "five": 5,
                      "six": 6, "seven": 7, "eight": 8,
                      "nine": 9, "ten": 10}

        def _byte_unit(m):
            from fractions import Fraction
            sign, coef, unit = m.group(1) or "", m.group(2), \
                m.group(3)
            if coef.casefold() in _word_coef:
                val = Fraction(_word_coef[coef.casefold()])
            else:
                if len(coef) > 15:
                    return m.group(0)
                if "," in coef:
                    whole, frac = coef.split(",")
                    coef = whole + frac if len(frac) == 3 \
                        and whole not in ("", "0") \
                        else whole + "." + frac
                val = Fraction(coef)
            power = "KMGT".index(unit[0].upper()) + 1
            low = unit.casefold()
            is_bits = low.endswith("bit") or unit[-1] == "b"
            if "ibi" in low:        # KiB/kibibyte/Kibit
                mults = [1024 ** power]
            elif is_bits:
                # kbit native bits; kb common denominator.
                mults = [1000 ** power]
            else:                   # KB/kilobyte dual
                mults = [1000 ** power, 1024 ** power]
            # Cycle 710 + council 2-1 (A2 park dissent
            # recorded): cross-dimension bits<->bytes was
            # parked 709 and laundered assert_absent --
            # 8000 vs 1kb, 125 vs 1kbit, 8192 vs 1KiB,
            # 128 vs 1Kibit (proven). One exact step only
            # (bytes x8, bits /8 Fraction, never rounded),
            # same prefix system, sign preserved, percent-
            # bound ratio emits no cross value. Absent-only.
            results = []
            for mult in mults:
                native = val * mult
                results.append(native)
                if not m.group(4):
                    results.append(native / 8 if is_bits
                                   else native * 8)
            toks = []
            for res in results:
                if res >= 10 ** 18:
                    continue
                if res.denominator == 1:
                    toks.append("%sv%d" % (sign, res))
                    continue
                den, places = res.denominator, 0
                while den % 2 == 0:
                    den //= 2; places += 1
                while den % 5 == 0:
                    den //= 5; places += 1
                if den != 1 or places > 6:
                    continue
                # Fraction token (102.4 -> 512f5): a d-token
                # here gets magnitude-merged (v100102d4).
                toks.append("%sv%df%d" % (sign, res.numerator,
                                          res.denominator))
            return m.group(0) + "".join(" " + x for x in toks)
        raw = re.sub(
            r"(?<![\w.])([-+])?(\d+(?:[.,]\d+)?)[ \t-]?"
            r"(KiB|MiB|GiB|TiB|kB|KB|MB|GB|TB|Kibit|Mibit|"
            r"Gibit|Tibit|kbit|Kbit|Mbit|Gbit|Tbit|kb|Mb|Gb|Tb)"
            r"(%?)(?![A-Za-z/])", _byte_unit, raw)
        raw = re.sub(
            r"(?<![\w.])([-+])?(\d+(?:[.,]\d+)?|(?i:a|an|one|"
            r"two|three|four|five|six|seven|eight|nine|ten))"
            r"[ \t-](?i:(kibibytes?|mebibytes?|gibibytes?|"
            r"tebibytes?|kilobytes?|megabytes?|gigabytes?|"
            r"terabytes?|kibibits?|mebibits?|gibibits?|"
            r"tebibits?|kilobits?|megabits?|gigabits?|"
            r"terabits?))(%?)(?![A-Za-z])", _byte_unit, raw)
        # Cycle 706: OCR-confusable tokens (5OO/S00/SOO/l00)
        # laundered assert_absent (proven). Pre-casefold:
        # case is evidence (SOO numeric, soo a word).
        raw = _mark_ocr(raw)
        # Cycle 705: vinculum (combining overline U+0305 /
        # U+203E = x1000, double U+033F = x1000000) pre-marked
        # before mark-strip erases it: V-overline = 5000,
        # D-overline = 500000. Whole-numeral and per-letter
        # readings both emitted (XV-overline = 15000 and
        # 10+5000); letters retained as constituents.
        def _vinculum(m):
            seq = m.group(0)
            letters = re.findall(r"[IVXLCDMivxlcdm]", seq)
            mults = []
            for part in re.finditer(
                    r"([IVXLCDMivxlcdm])"
                    r"(\u0305|\u203e|\u033f)?", seq):
                mults.append(1000000 if part.group(2) == "\u033f"
                             else 1000 if part.group(2) else 1)
            upper = "".join(letters).upper()
            whole = _roman_value(upper)
            vals = []
            if whole:
                vals.append(whole * max(mults))
            per = sum(_ROMAN_VALS[c] * mult
                      for c, mult in zip(upper, mults))
            # Suffix reading: plain prefix + overlined tail.
            tail = 0
            for c, mult in zip(reversed(upper),
                               reversed(mults)):
                if mult == 1 and tail:
                    break
                tail += _ROMAN_VALS[c] * mult
            head = _roman_value(upper[:len(upper)
                                       - sum(1 for x in mults
                                             if x > 1)]) \
                if any(x > 1 for x in mults) else None
            if head and tail:
                vals.append(head + tail)
            if per:
                vals.append(per)
            return upper + "".join(
                " v%d" % v for v in dict.fromkeys(vals))
        raw = re.sub(
            r"(?<![\w])(?:[IVXLCDMivxlcdm]"
            r"(?:\u0305|\u203e|\u033f))+", _vinculum, raw)
        raw = re.sub(
            r"(?<![\w])[IVXLCDM]{1,14}"
            r"(?:[IVXLCDM](?:\u0305|\u203e|\u033f))+",
            _vinculum, raw)
        # Mark Roman numerals before casefold erases the
        # uppercase signal (704): D = 500, XIV = 14.
        raw = _mark_roman(raw)
    t = _strip_marks(_mark_typo_spaces(raw).casefold())
    t = _join_grouped(t, absent=absent)
    t = t.replace("n't", " not").replace("n\u2019t", " not")
    t = t.replace("\u2212", "-")   # true minus; context decides
    if absent:
        t = _absent_sci_rewrite(t)
    toks = [_affixed_token(t, m)
            for m in re.finditer(r"[^\W_]+", t)]
    if absent:
        toks = _absent_merge_units(toks)
    return toks


# Cycle 700 + council 3/3: magnitude/unit words laundered
# assert_absent -- "500" vs "500K", "500000" vs "500K" both
# ways, "500 DH" vs "500 درهم", "500 dollars" vs "$500",
# "1500" vs "1.5K" all passed falsely (proven). Council
# narrowing: canonicalization is ABSENT-ONLY (over-match
# aborts safely); action/label identity stays exact raw
# (500 != 500K != 500 DH, 500 DH != 500 درهم action-side;
# symbols are not currency identities). Absent: unit/magnitude
# words adjacent to a number fold into its token (longest
# known forms only, never an arbitrary word), abbreviated
# magnitudes are RANGES (rounded/truncated display: 1.5K
# catches 1523, 500K catches 500000), exact Decimal-free
# integer arithmetic, directional sign/unit as cycle 699.
# Cycle 701 + council 3/3: scientific notation laundered
# assert_absent -- "500" vs "5e2", "1500" vs "1.5e3",
# "1000000" vs "1e6", ".5K" vs "500" all passed falsely
# (proven); action "-5e2" matched "5e2" (affix dropped on
# digit-letter-digit core). Council conditions: absent-only
# canonicalization, action exact raw; significant-figure
# RANGE not exact point (5e2 = [450,550), 1.5e3 =
# [1450,1550), 1e6 over-blocks [500000,1500000) -- safe
# direction, recorded); exact integer arithmetic, exponent
# capped; hard boundaries (5e, A5e2, 5e2abc, 1.5e3.4 never
# parse; known unit/magnitude suffix may attach: 5e2DH,
# 5e2K composes); no version/build context exemption (that
# exemption is itself a laundering channel); raw-token union
# in _absent_identity so canonicalization never shrinks
# matching. Parked residuals: hex 0x1F4, 5x10^2 / superscript
# forms, fractions, comma-3-digit mantissa ambiguity
# (1,234e3 read as grouped, consistent with absent join).
# Encoded absent token: <center>r<step>q<scale> meaning
# center/10^scale +- step/(2*10^scale), half-open.
_SCI_RE = re.compile(
    r"(?<![\w.])(\d+(?:[.,]\d+)?|[.,]\d+)[eE]([+-]?\d+)"
    r"(kdh|mdh|dh|mad|usd|eur|gbp|jpy|chf|sar|k|m|b)?"
    r"(?![\w]|\.\d)")


_VULGAR = {"\u00bc": (1, 4), "\u00bd": (1, 2), "\u00be": (3, 4),
           "\u2150": (1, 7), "\u2151": (1, 9), "\u2152": (1, 10),
           "\u2153": (1, 3), "\u2154": (2, 3), "\u2155": (1, 5),
           "\u2156": (2, 5), "\u2157": (3, 5), "\u2158": (4, 5),
           "\u2159": (1, 6), "\u215a": (5, 6), "\u215b": (1, 8),
           "\u215c": (3, 8), "\u215d": (5, 8), "\u215e": (7, 8)}
_SUPER = {"\u2070": "0", "\u00b9": "1", "\u00b2": "2",
          "\u00b3": "3", "\u2074": "4", "\u2075": "5",
          "\u2076": "6", "\u2077": "7", "\u2078": "8",
          "\u2079": "9", "\u207b": "-"}


def _frac_token(num, den):
    from fractions import Fraction
    if den == 0:
        return None
    f = Fraction(num, den)
    return "%df%d" % (f.numerator, f.denominator)


# Cycle 702 + council 3/3 (chair synthesis): radix literals,
# bare fractions, strict x10^ power forms and vulgar glyphs
# laundered assert_absent -- "500" vs 0x1F4/0o764/0b111110100,
# "0.5"/"50%" vs 1/2, "500" vs 5x10^2/5x10\u00b2 (proven);
# action "-0x1F4" matched "0x1F4". Absent-only canonicalize,
# action exact raw, raw union, no date/ratio/context
# exemption (exemption = laundering channel; date pairs emit
# adjacent fractions, false abort is the safe direction).
# Percent is scale: 50% == 1/2 == 0.5 absent-side both ways,
# never 50. Parked: mixed numbers, colon ratios, bare hex
# (#1F4 color), legacy octal 0764, suffix radix, words.
def _absent_radix_frac_power(t):
    extra = []
    for glyph, (num, den) in _VULGAR.items():
        t = t.replace(glyph, " " + _frac_token(num, den) + " ")
    # Strict power: mantissa x10^exp / x10<superscript>, or
    # bare 10^exp / 10<superscript>. 5x10 alone is dimensions.
    sup = "".join(_SUPER)
    power_re = re.compile(
        r"(?<![\w.])(?:(\d+(?:\.\d+)?|[.,]\d+)\s*[x\u00d7\u00b7*]\s*)?"
        r"10(?:\s*\^\s*\(?([+-]?\d{1,2})\)?|([" + sup + r"]+))"
        r"(?![\w]|\.\d)")

    def _power(m):
        mant = m.group(1) or "1"
        if m.group(2) is not None:
            exp = int(m.group(2))
        else:
            exp = int("".join(_SUPER[c] for c in m.group(3)))
        if abs(exp) > 30 or len(mant) > 32:
            return m.group(0)
        from fractions import Fraction
        mant = mant.replace(",", ".")
        if mant.startswith("."):
            mant = "0" + mant
        w, _, f = mant.partition(".")
        val = Fraction(int(w + f), 10 ** len(f)) * Fraction(10) ** exp
        return _frac_token(val.numerator, val.denominator)
    t = power_re.sub(_power, t)
    # Radix literals, maximal digits; known-unit split also
    # emitted (0x1F4DH = 0x1F4D + H and 0x1F4 + DH).
    radix_re = re.compile(
        r"(?<![\w])0([xob])([0-9a-f_]+)([a-z]*)", re.I)
    bases = {"x": (16, "0123456789abcdef"), "o": (8, "01234567"),
             "b": (2, "01")}

    def _radix(m):
        kind, digits, tail = m.group(1).lower(), m.group(2), m.group(3)
        base, valid = bases[kind]
        if len(digits) > 64 or digits.endswith("_") \
                or any(c not in valid + "_" for c in digits.lower()):
            return m.group(0)
        clean = digits.replace("_", "")
        if not clean:
            return m.group(0)
        out = str(int(clean, base)) + tail
        # Split-before-known-unit candidate.
        for cut in range(len(digits) - 1, 0, -1):
            suf = digits[cut:].replace("_", "") + tail
            head = digits[:cut].replace("_", "")
            if head and suf in ("dh", "mad", "usd", "eur", "gbp",
                                "k", "m", "b", "kdh", "mdh"):
                extra.append(str(int(head, base)) + suf)
                break
        return out
    t = radix_re.sub(_radix, t)
    # Bare fractions a/b and a\u2044b, adjacent pairs in chains
    # (12/05/2026 emits 12/5 and 5/2026; no date exemption).
    frac_re = re.compile(r"(?<![\w/.])(\d{1,18})[/\u2044](-?\d{1,18})"
                         r"(?![\w])")
    for m in re.finditer(r"(?=(\d{1,18})[/\u2044](-?\d{1,18}))", t):
        tok = _frac_token(int(m.group(1)), int(m.group(2)))
        if tok:
            extra.append(tok)

    def _frac(m):
        tok = _frac_token(int(m.group(1)), int(m.group(2)))
        return tok if tok else m.group(0)
    t = frac_re.sub(_frac, t)
    # Cycle 703 + council 3/3: mixed numbers, colon ratios,
    # bare hex, legacy octal and suffix radix laundered
    # assert_absent -- 1.5 vs 1 1/2 and 1½ (NFKD made it
    # improper 11/2), 0.5/50% vs 1:2, 500 vs #1F4 / 0764 /
    # 1F4h / 764o (proven). Absent-only DUAL emission: raw
    # constituents stay, typed v-canonical alternatives are
    # added adjacent (never plain text, never recursive);
    # sign/currency/unit/percent bind in the span; colon
    # chains emit adjacent pairs; ratio-percent also emits
    # the scaled reading (1:2% = 50%); CSS hex emits literal
    # + expanded; suffix b keeps its magnitude reading.
    # No time/color/ID exemption (A3 dissent overruled 2-1,
    # false abort is the safe direction). Caps are by
    # significant digits; overflow forms stay raw (declared
    # residual, like 701/702). Words/expressions parked.
    _unit_alt = (r"kdh|mdh|dh|mad|usd|eur|gbp|jpy|chf|sar|"
                 r"dirhams?|dollars?|euros?|pounds?|yen|"
                 r"francs?|riyals?|dinars?|درهم|دراهم|ريال|"
                 r"دينار|percent|بالمئة|بالمائة|thousand|"
                 r"million|billion|ألف|الف|آلاف|الاف|مليون|"
                 r"ملايين|مليار|ملايير|k|m|b")
    _suf = (r"(?:\s*(%|[" + _CURRENCY + r"])|\s+(" + _unit_alt
            + r")(?:\s+(" + _unit_alt + r"))?)?")
    _pre = r"(?<![\w#])([+-]?[%$" + _CURRENCY[1:] + r"]?)"
    _att = r"(kdh|mdh|dh|mad|usd|eur|gbp|jpy|chf|sar|k|m|b)?"
    _end = r"(?![\w]|\.\d)"

    def _emit(src, m, prefix, original, values, suffix,
              attached="", scaled=None):
        if not values:
            return m.group(0)
        sign = prefix[:1] if prefix[:1] in "+-" else ""
        cur = prefix[len(sign):]
        signs = [sign]
        if not sign and m.start() > 0 \
                and src[m.start() - 1] in "+-":
            signs.append(src[m.start() - 1])  # ambiguous sign
        attaches = []
        if attached:
            attaches.append(attached)
        pct, word1, word2 = suffix
        if pct:
            attaches.append("%" if pct in "%\u066a" else pct)
        words = [w for w in (word1, word2) if w]
        if words:
            mapped = []
            for w in words:
                if w in _ABSENT_MAG_WORDS:
                    mapped.append((0, _ABSENT_MAG_WORDS[w]))
                elif w in _ABSENT_UNIT_WORDS:
                    mapped.append((1, w))
                else:
                    mapped.append((1, w))
            attaches.append("".join(
                x for _, x in sorted(mapped, key=lambda p: p[0])))
            attaches.extend(x for _, x in mapped)
            if attached:
                attaches.append(
                    "".join(x for _, x in sorted(
                        mapped, key=lambda p: p[0])) + attached)
                attaches.append(attached + "".join(
                    x for _, x in sorted(mapped,
                                         key=lambda p: p[0])))
        if cur:
            attaches.append("%" if cur in "%\u066a" else cur)
        if not attaches:
            attaches = [""]
        canons = []
        for val in values:
            for sgn in signs:
                v, s = val, sgn
                if v.startswith("-"):
                    v = v[1:]
                    s = "-" if s != "-" else "+"
                for att in dict.fromkeys(attaches):
                    canons.append(s + "v" + v + att)
        if scaled and pct in ("%", "\u066a"):
            for val in scaled:
                canons.append(sign + "v" + val + "%")
        return original + " " + " ".join(
            dict.fromkeys(canons))

    def _sig(digits):
        return len(digits.lstrip("0")) or 1

    # Bare hex #1F4 (CSS literal + 3/4-digit expansion),
    # known-unit split candidate like radix (#1F4DH).
    src = t

    def _bare_hex(m):
        prefix, digits, attached = m.group(1), m.group(2), \
            m.group(3) or ""
        if _sig(digits) > 32:
            return m.group(0)
        values = [str(int(digits, 16))]
        if not attached and len(digits) in (3, 4):
            expanded = "".join(c * 2 for c in digits)
            values.append(str(int(expanded, 16)))
        if attached and attached[0] in "0123456789abcdef":
            values.append(str(int(digits + attached[0], 16)))
        return _emit(src, m, prefix,
                     prefix + "#" + digits + attached, values,
                     m.group(4, 5, 6), attached)
    t = re.sub(_pre + r"#([0-9a-f]{3,64})" + _att + _suf + _end,
               _bare_hex, t)
    # Suffix radix: 1F4h / 764o / 101b (b also magnitude).
    for pat, base in ((r"([0-9][0-9a-f]{0,63})h", 16),
                      (r"([0-7]{1,64})o", 8),
                      (r"([01]{1,64})b", 2)):
        src = t

        def _suffix_radix(m, base=base, src=src):
            prefix, digits, attached = m.group(1), m.group(2), \
                m.group(3) or ""
            if _sig(digits) > 36:
                return m.group(0)
            marker = {16: "h", 8: "o", 2: "b"}[base]
            return _emit(src, m, prefix,
                         prefix + digits + marker + attached,
                         [str(int(digits, base))],
                         m.group(4, 5, 6), attached)
        t = re.sub(_pre + pat + _att + _suf + _end,
                   _suffix_radix, t)
    # Legacy octal 0764 (decimal reading stays as raw token).
    src = t

    def _legacy_octal(m):
        prefix, digits, attached = m.group(1), m.group(2), \
            m.group(3) or ""
        if _sig(digits) > 36:
            return m.group(0)
        return _emit(src, m, prefix, prefix + digits + attached,
                     [str(int(digits, 8))], m.group(4, 5, 6),
                     attached)
    t = re.sub(_pre + r"(0[0-7]{1,63})" + _att + _suf + _end,
               _legacy_octal, t)
    # Colon ratio chains 1:2 / 1:2:3 / 12:30 (no time
    # exemption): adjacent pairs, percent scaled reading.
    src = t

    def _colon(m):
        prefix, chain = m.group(1), m.group(2)
        parts = [int(p) for p in chain.split(":")]
        values, scaled = [], []
        for a, b in zip(parts, parts[1:]):
            if b == 0 or _sig(str(abs(a))) > 18 \
                    or _sig(str(abs(b))) > 18:
                continue
            tok = _frac_token(a, b)
            if tok:
                values.append(tok)
                from fractions import Fraction
                sc = Fraction(a * 100, b)
                scaled.append(str(sc.numerator)
                              if sc.denominator == 1 else
                              _frac_token(sc.numerator,
                                          sc.denominator))
        return _emit(src, m, prefix, prefix + chain, values,
                     m.group(3, 4, 5), scaled=scaled)
    t = re.sub(_pre + r"(\d{1,19}(?::-?\d{1,19})+)" + _suf
               + _end, _colon, t)
    # Hyphen mixed/subtraction 1-1/2: emit both readings.
    src = t

    def _hyphen_mixed(m):
        prefix = m.group(1)
        w, n, d = (int(m.group(i)) for i in (2, 3, 4))
        if d == 0:
            return m.group(0)
        values = [_frac_token(w * d + n, d),
                  _frac_token(w * d - n, d)]
        return _emit(src, m, prefix,
                     "%s%d-%df%d" % (prefix, w, n, d),
                     [v for v in values if v], m.group(5, 6, 7))
    t = re.sub(_pre + r"(\d{1,19})-(\d{1,19})f(\d{1,19})"
               + _suf + _end, _hyphen_mixed, t)
    # Spaced/attached mixed 1 1/2, 1½ (vulgar pre-marked).
    src = t

    def _mixed(m):
        prefix = m.group(1)
        w, n, d = (int(m.group(i)) for i in (2, 3, 4))
        if d == 0:
            return m.group(0)
        return _emit(src, m, prefix,
                     "%s%d %df%d" % (prefix, w, n, d),
                     [_frac_token(w * d + n, d)],
                     m.group(5, 6, 7))
    t = re.sub(_pre + r"(\d{1,19})\s+(\d{1,19})f(\d{1,19})"
               + _suf + _end, _mixed, t)
    # Bare fraction percent scaled reading: 1/2% also 50%.
    def _frac_pct(m):
        n, d = int(m.group(1)), int(m.group(2))
        if d == 0:
            return m.group(0)
        from fractions import Fraction
        sc = Fraction(n * 100, d)
        scaled = str(sc.numerator) if sc.denominator == 1 \
            else _frac_token(sc.numerator, sc.denominator)
        return "%df%d%% v%s%%" % (n, d, scaled)
    t = re.sub(r"(?<![\w])(\d{1,18})f(\d{1,18})\s*%",
               _frac_pct, t)
    extra = [e for e in dict.fromkeys(extra)
             if e not in t.split()]
    if extra:
        t = t + " " + " ".join(extra)
    return t


# Cycle 704 + council 3/3: number words, Roman numerals and
# arithmetic expressions laundered assert_absent -- "500" vs
# five hundred / cinq cents / خمسمائة / D / 250+250 / 2*250,
# "0.5" vs half (proven). Absent-only v-token emission,
# constituents preserved, symmetric extraction, action exact
# raw, no pronoun/article/vitamin exemption (A3 park
# overruled 2-1; false-abort cost recorded). Bounded
# EN/FR/AR+Darija grammar with subspan emission; Roman
# uppercase canonical+additive, Unicode forms, lowercase
# multi-letter canonical; expressions <=4 operands exact
# Fraction, Unicode/textual ops, canonical-form operands,
# ascending a-b also emits interval containment. Residuals:
# misspellings/OCR, vague quantifiers, sqrt/log, vinculum,
# AR ordinals, lowercase single-letter Roman.
_ROMAN_VALS = {"I": 1, "V": 5, "X": 10, "L": 50, "C": 100,
               "D": 500, "M": 1000}
_ROMAN_UNICODE = {"\u2160": "I", "\u2161": "II", "\u2162": "III",
                  "\u2163": "IV", "\u2164": "V", "\u2165": "VI",
                  "\u2166": "VII", "\u2167": "VIII",
                  "\u2168": "IX", "\u2169": "X", "\u216a": "XI",
                  "\u216b": "XII", "\u216c": "L", "\u216d": "C",
                  "\u216e": "D", "\u216f": "M",
                  "\u2170": "i", "\u2171": "ii", "\u2172": "iii",
                  "\u2173": "iv", "\u2174": "v", "\u2175": "vi",
                  "\u2176": "vii", "\u2177": "viii",
                  "\u2178": "ix", "\u2179": "x", "\u217a": "xi",
                  "\u217b": "xii", "\u217c": "l", "\u217d": "c",
                  "\u217e": "d", "\u217f": "m"}


def _roman_value(tok):
    """Value of a plausible Roman token or None. Canonical
    and additive variants (IIII, DCCCC, IC) accepted --
    over-match is the safe direction; absurd repetition
    (>4 same, VV/LL/DD) rejected."""
    if not tok or len(tok) > 15 \
            or any(c not in _ROMAN_VALS for c in tok):
        return None
    if re.search(r"(.)\1{4,}", tok) \
            or re.search(r"([VLD])\1", tok):
        return None
    total, prev = 0, 0
    for c in reversed(tok):
        v = _ROMAN_VALS[c]
        total = total - v if v < prev else total + v
        prev = max(prev, v)
    return total if 0 < total <= 9999 else None


# Cycle 706 + council 3/3 (majority-narrowed): OCR-confusable
# tokens, enclosed digit sequences, two-letter lowercase Roman
# and word-operand composition laundered assert_absent --
# "500" vs 5OO/S00/SOO, "100" vs l00, "500" vs circled
# sequence, "4" vs iv, "24" vs two dozen, "500" vs five 100
# (proven). Absent-only v-token emission, constituents
# preserved, symmetric extraction, action exact raw. Council
# narrowing (2/3, first park-majority after 702-705): single
# lowercase Roman (v/x/l/c/d/m) and length-2 all-confusable
# (GO/IS/IO) PARKED -- vernacular collision cost priced;
# all-confusable emits only uppercase length>=3 (SOO), mixed
# digit+confusable always; G dual-emits 6/9 capped (overflow
# emits all-6/all-9, named residual, no fail-closed sentinel
# per 705); decimal structure preserved (5.OO is 5.00, comma
# form dual-emits grouped); sign/currency/percent/paren/unit
# bind into the v token. Residuals: single lowercase Roman,
# len-2 all-confusable, misspellings, vague quantifiers,
# telemetry/kill-switch/shadow, scope_kind, provenance.
_ENCLOSED_DIGITS = {}
# Cycle 708: parenthesized (⑸) and digit-full-stop (⒈)
# enclosed digits were missing -- ⑸⓪⓪ laundered 500
# (proven); multi-digit enclosed ⑩-⑳/⒑-⒛ expand too
# (council 708 A1+A3 explicit map over A2 contiguous-only).
for _base in (0x2460, 0x24F5, 0x2776, 0x2780, 0x278A,
              0x2474, 0x2488):
    for _i in range(9):
        _ENCLOSED_DIGITS[chr(_base + _i)] = str(_i + 1)
for _base in (0x2469, 0x247D, 0x2491):
    for _i in range(11):
        _ENCLOSED_DIGITS[chr(_base + _i)] = str(_i + 10)
_ENCLOSED_DIGITS["\u24ea"] = "0"      # circled zero
_ENCLOSED_DIGITS["\U0001f10d"] = "0"  # negative circled zero
_OCR_MAP = {"O": "0", "o": "0", "I": "1", "l": "1",
            "S": "5", "s": "5", "Z": "2", "z": "2",
            "B": "8", "b": "8", "Q": "9", "q": "9"}


def _ocr_values(tok):
    """Digit-string readings of a confusable token; G/g is
    ambiguous 6/9, dual-emitted, capped at 8 variants."""
    variants = [""]
    for c in tok:
        opts = ("6", "9") if c in "Gg" else \
            (_OCR_MAP.get(c, c),)
        variants = [v + o for v in variants for o in opts]
        if len(variants) > 8:
            return ["".join("6" if c in "Gg"
                             else _OCR_MAP.get(c, c)
                             for c in tok),
                    "".join("9" if c in "Gg"
                             else _OCR_MAP.get(c, c)
                             for c in tok)]
    return list(dict.fromkeys(variants))


def _mark_ocr(raw):
    cur = "[$\u20ac\u00a3\u00a5]"
    pat = re.compile(
        r"(?<![\w])(\()?(?<![\w])([+\-]?" + cur + r"?|"
        + cur + r"[+\-]?)"
        r"([0-9OoIlSsZzBbGgQq]{2,12})"
        r"(DH|USD|EUR|MAD|Kdh|Mdh|dh|usd|eur|mad|kdh|mdh"
        r"|[%$€£¥KMBkmb])?"
        r"(\))?(?![\w])")

    def _sub(m):
        paren_l, pre, tok, suf, paren_r = m.groups()
        has_digit = any(c.isdigit() for c in tok)
        has_letter = any(c.isalpha() for c in tok)
        if not has_letter:
            return m.group(0)
        if not has_digit and not (len(tok) >= 3
                                  and tok.isupper()):
            return m.group(0)
        # Word-shaped letter runs are not OCR numbers:
        # log10 (run "log") must keep its function parse;
        # runs >2 emit only all-shape (OOO/lll) or the
        # no-digit uppercase case (SOO) above.
        if has_digit and any(
                len(run) > 2
                and not all(c in "OoIl" for c in run)
                for run in re.findall(r"[A-Za-z]+", tok)):
            return m.group(0)
        if bool(paren_l) != bool(paren_r):
            paren_l = paren_r = None
        sign = "-" if "-" in pre else \
            ("+" if "+" in pre else "")
        if sign and m.start() > 0 \
                and raw[m.start() - 1].isalnum():
            sign = ""      # glued minus is subtraction
        unit = next((c for c in pre + (suf or "")
                     if c in "$€£¥%"), "")
        mag = ""
        if suf and suf.lower() in ("k", "m", "b"):
            mag = suf.lower()
        elif suf and suf not in "$€£¥%":
            unit = suf.lower()
            if unit in ("kdh", "mdh"):
                mag, unit = unit[0], "dh"
            elif unit in ("usd",):
                unit = "$"
            elif unit in ("eur",):
                unit = "€"
            elif unit in ("mad",):
                unit = "dh"
        toks = []
        for val in _ocr_values(tok):
            core = "v" + val + mag + unit
            if paren_l:
                toks.append("(" + core + ")")
            toks.append(sign + core)
            if unit == "%" and not mag:
                # Percent is scale (702/705): also scaled.
                scaled = _frac_token(int(val), 100)
                if scaled:
                    toks.append(sign + "v" + scaled)
        return m.group(0) + " " + " ".join(
            dict.fromkeys(toks))

    raw = pat.sub(_sub, raw)
    # Decimal confusable: 5.OO is 5.00 (never 500); comma
    # form dual-emits the grouped reading (5,OO = 500).
    dec = re.compile(
        r"(?<![\w])([0-9OoIlSsZzBbGgQq]{1,9})([.,])"
        r"([0-9OoIlSsZzBbGgQq]{1,6})(?![\w])")

    def _dec(m):
        whole, sep, frac = m.groups()
        if not any(c.isalpha() for c in whole + frac):
            return m.group(0)
        if not any(c.isdigit() for c in whole + frac) \
                and not (whole + frac).isupper():
            return m.group(0)
        if any(len(run) > 2
               and not all(c in "OoIl" for c in run)
               for run in re.findall(r"[A-Za-z]+",
                                     whole + frac)):
            return m.group(0)
        toks = []
        for w in _ocr_values(whole):
            for f in _ocr_values(frac):
                toks.append("v%sd%s" % (w, f))
                if sep == ",":
                    toks.append("v" + w + f)
        return m.group(0) + " " + " ".join(
            dict.fromkeys(toks[:8]))

    return dec.sub(_dec, raw)


def _mark_roman(raw):
    # Cycle 727 + council 2-1 (A+B adopt; C context-
    # classifier dissent recorded): a single ASCII Roman
    # letter false-aborted on structural Windows text --
    # needle 100 vs "C:\\Users" (C=100), 500 vs "D drive",
    # 1 vs "I agree", 10 vs "X close" (490-pair benign
    # corpus, proven). This explicitly supersedes cycle
    # 704's no-exemption ruling for single letters: the
    # collision is structural, not vernacular. ASCII
    # Roman now requires >=2 letters, symmetric needle/
    # screen; raw identity (D vs D) unchanged. Unicode
    # Roman glyphs are unambiguous and keep emitting
    # (single glyph included); vinculum unchanged.
    # Residual accepted: standalone "total D" = 500
    # laundering, counted shadow-only (single_roman).
    for glyph, ascii_form in _ROMAN_UNICODE.items():
        if ascii_form.isupper():
            val = _roman_value(ascii_form)
            raw = raw.replace(
                glyph, ascii_form + " v%d" % val)
        else:
            raw = raw.replace(glyph, ascii_form)

    def _sub(m):
        val = _roman_value(m.group(0))
        return m.group(0) + " v%d" % val if val else m.group(0)
    return re.sub(r"(?<![\w])[IVXLCDM]{2,}(?![\w])",
                  _sub, raw)


# Number-word lexicon: word -> (kind, value); kind a=add,
# h=hundred-scale, s=big scale, f=fraction, o=ordinal-scale.
def _lex():
    lex = {}
    en = ("zero one two three four five six seven eight nine "
          "ten eleven twelve thirteen fourteen fifteen "
          "sixteen seventeen eighteen nineteen").split()
    for i, w in enumerate(en):
        lex[w] = ("a", i)
    for w, v in (("twenty", 20), ("thirty", 30),
                 ("forty", 40), ("fifty", 50), ("sixty", 60),
                 ("seventy", 70), ("eighty", 80),
                 ("ninety", 90), ("dozen", 12),
                 ("score", 20), ("gross", 144)):
        lex[w] = ("a", v)
    lex["hundred"] = ("h", 100)
    lex["hundreds"] = ("h", 100)
    for w, v in (("thousand", 10 ** 3), ("million", 10 ** 6),
                 ("billion", 10 ** 9), ("grand", 10 ** 3)):
        lex[w] = ("s", v)
    lex["half"] = ("f", (1, 2))
    lex["quarter"] = ("f", (1, 4))
    for w, v in (("tenth", 10), ("hundredth", 100),
                 ("thousandth", 10 ** 3),
                 ("millionth", 10 ** 6)):
        lex[w] = ("o", v)
    for w, v in (("zero", 0), ("un", 1), ("une", 1),
                 ("deux", 2), ("trois", 3), ("quatre", 4),
                 ("cinq", 5), ("six", 6), ("sept", 7),
                 ("huit", 8), ("neuf", 9), ("dix", 10),
                 ("onze", 11), ("douze", 12),
                 ("treize", 13), ("quatorze", 14),
                 ("quinze", 15), ("seize", 16)):
        lex[w] = ("a", v)
    for w, v in (("vingt", 20), ("vingts", 20),
                 ("trente", 30), ("quarante", 40),
                 ("cinquante", 50), ("soixante", 60),
                 ("septante", 70), ("huitante", 80),
                 ("octante", 80), ("nonante", 90),
                 ("douzaine", 12), ("centaine", 100),
                 ("millier", 1000)):
        lex[w] = ("a", v)
    lex["cent"] = ("h", 100)
    lex["cents"] = ("h", 100)
    for w, v in (("mille", 10 ** 3), ("million", 10 ** 6),
                 ("milliard", 10 ** 9)):
        lex[w] = ("s", v)
    lex["demi"] = ("f", (1, 2))
    lex["demie"] = ("f", (1, 2))
    lex["quart"] = ("f", (1, 4))
    # Arabic/Darija, folded forms (ة->ه, ى->ي, hamza->ا).
    ar = {"صفر": 0, "واحد": 1, "واحده": 1, "احد": 1, "احدى": 1,
          "اثنان": 2, "اثنين": 2, "اثنا": 2, "اثنتان": 2,
          "جوج": 2, "زوج": 2, "ثلاثه": 3, "ثلاث": 3,
          "تلاته": 3, "تلات": 3, "اربعه": 4, "اربع": 4,
          "خمسه": 5, "خمس": 5, "سته": 6, "ست": 6,
          "سبعه": 7, "سبع": 7, "ثمانيه": 8, "ثماني": 8,
          "ثمان": 8, "تسعه": 9, "تسع": 9, "عشره": 10,
          "عشر": 10, "عشرون": 20, "عشرين": 20,
          "ثلاثون": 30, "ثلاثين": 30, "اربعون": 40,
          "اربعين": 40, "خمسون": 50, "خمسين": 50,
          "ستون": 60, "ستين": 60, "سبعون": 70,
          "سبعين": 70, "ثمانون": 80, "ثمانين": 80,
          "تسعون": 90, "تسعين": 90, "ميتين": 200,
          "مايتين": 200, "الفان": 2000, "الفين": 2000,
          "مليونان": 2000000, "دزينه": 12}
    for w, v in ar.items():
        lex[w] = ("a", v)
    for base in ("مايه", "ميه"):
        lex[base] = ("h", 100)
        for pre, v in (("ثلاث", 300), ("اربع", 400),
                       ("خمس", 500), ("ست", 600),
                       ("سبع", 700), ("ثمان", 800),
                       ("تسع", 900)):
            lex[pre + base] = ("a", v)
    for w, v in (("الف", 10 ** 3), ("الاف", 10 ** 3),
                 ("مليون", 10 ** 6), ("ملايين", 10 ** 6),
                 ("مليار", 10 ** 9), ("ملايير", 10 ** 9)):
        lex[w] = ("s", v)
    lex["نصف"] = ("f", (1, 2))
    lex["نص"] = ("f", (1, 2))
    lex["ربع"] = ("f", (1, 4))
    lex["ثلث"] = ("f", (1, 3))
    lex["تلت"] = ("f", (1, 3))
    # Cycle 705: ordinals (AR masc/fem, definite/bare, folded
    # forms; EN; FR). Compounds parse additively: الحادي عشر
    # 1+10, الحادي والعشرون 1+20, twenty-first 20+1; subspan
    # emission is the established over-match (704).
    ar_ord = {"اول": 1, "اولي": 1, "حادي": 1, "حاديه": 1,
              "ثاني": 2, "ثانيه": 2, "ثالث": 3, "ثالثه": 3,
              "رابع": 4, "رابعه": 4, "خامس": 5, "خامسه": 5,
              "سادس": 6, "سادسه": 6, "سابع": 7, "سابعه": 7,
              "ثامن": 8, "ثامنه": 8, "تاسع": 9, "تاسعه": 9,
              "عاشر": 10, "عاشره": 10}
    for w, v in list(ar_ord.items()):
        lex[w] = ("a", v)
        lex["ال" + w] = ("a", v)
    for w, v in (("العشرون", 20), ("العشرين", 20),
                 ("الثلاثون", 30), ("الثلاثين", 30),
                 ("الاربعون", 40), ("الاربعين", 40),
                 ("الخمسون", 50), ("الخمسين", 50),
                 ("الستون", 60), ("الستين", 60),
                 ("السبعون", 70), ("السبعين", 70),
                 ("الثمانون", 80), ("الثمانين", 80),
                 ("التسعون", 90), ("التسعين", 90),
                 ("المايه", 100), ("الميه", 100),
                 ("الالف", 1000)):
        lex[w] = ("a", v)
    for w, v in (("first", 1), ("second", 2), ("third", 3),
                  ("fourth", 4), ("fifth", 5), ("sixth", 6),
                  ("seventh", 7), ("eighth", 8), ("ninth", 9),
                  ("eleventh", 11), ("twelfth", 12),
                  ("thirteenth", 13), ("fourteenth", 14),
                  ("fifteenth", 15), ("sixteenth", 16),
                  ("seventeenth", 17), ("eighteenth", 18),
                  ("nineteenth", 19), ("twentieth", 20),
                  ("thirtieth", 30), ("fortieth", 40),
                  ("fiftieth", 50), ("sixtieth", 60),
                  ("seventieth", 70), ("eightieth", 80),
                  ("ninetieth", 90)):
        lex[w] = ("a", v)
    for w, v in (("premier", 1), ("premiere", 1),
                  ("deuxieme", 2), ("troisieme", 3),
                  ("quatrieme", 4), ("cinquieme", 5),
                  ("sixieme", 6), ("septieme", 7),
                  ("huitieme", 8), ("neuvieme", 9),
                  ("dixieme", 10), ("onzieme", 11),
                  ("douzieme", 12), ("vingtieme", 20),
                  ("trentieme", 30), ("quarantieme", 40),
                  ("cinquantieme", 50), ("soixantieme", 60),
                  ("centieme", 100)):
        lex[w] = ("a", v)
    # Cycle 720 + council 2-1 (contrarian C park dissent
    # recorded: treadmill/false-abort/locale; chair: five
    # Latin-script languages only, TR/RU/ZH + eight-y +
    # base64/morse parked). ES/DE/IT/PT/NL cardinal words
    # laundered assert_absent -- 500 vs quinientos /
    # funfhundert / cinquecento / quinhentos /
    # vijfhonderd, 80 vs ochenta/achtzig/ottanta/
    # oitenta/tachtig (proven). Folded forms (casefold +
    # mark strip: funf, dreissig, milhao). Article forms
    # of one (un/una/um/uma/ein/eine/een) excluded as
    # standalone entries; they count only inside a
    # sequence/compound (see _ARTICLE_ONES). Irregular
    # hundreds are additive values; regular hundred
    # words are multipliers; thousand/million scale.
    # Glued compounds (DE/NL/IT) segment in
    # _absent_words_expr, not by lexicon enumeration.
    _es = ("cero uno dos tres cuatro cinco seis siete "
           "ocho nueve diez once doce trece catorce "
           "quince dieciseis diecisiete dieciocho "
           "diecinueve veinte").split()
    for i, w in enumerate(_es):
        lex[w] = ("a", i)
    for w, v in (("veintiuno", 21), ("veintiun", 21),
                 ("veintidos", 22), ("veintitres", 23),
                 ("veinticuatro", 24), ("veinticinco", 25),
                 ("veintiseis", 26), ("veintisiete", 27),
                 ("veintiocho", 28), ("veintinueve", 29),
                 ("treinta", 30), ("cuarenta", 40),
                 ("cincuenta", 50), ("sesenta", 60),
                 ("setenta", 70), ("ochenta", 80),
                 ("noventa", 90), ("cien", 100),
                 ("doscientos", 200), ("doscientas", 200),
                 ("trescientos", 300),
                 ("trescientas", 300),
                 ("cuatrocientos", 400),
                 ("cuatrocientas", 400),
                 ("quinientos", 500), ("quinientas", 500),
                 ("seiscientos", 600), ("seiscientas", 600),
                 ("setecientos", 700), ("setecientas", 700),
                 ("ochocientos", 800), ("ochocientas", 800),
                 ("novecientos", 900),
                 ("novecientas", 900)):
        lex[w] = ("a", v)
    lex["ciento"] = ("h", 100)
    lex["mil"] = ("s", 10 ** 3)
    for w in ("millon", "millones"):
        lex[w] = ("s", 10 ** 6)
    _de = ("null eins zwei drei vier funf sechs sieben "
           "acht neun zehn elf zwolf dreizehn vierzehn "
           "funfzehn sechzehn siebzehn achtzehn "
           "neunzehn zwanzig").split()
    for i, w in enumerate(_de):
        lex[w] = ("a", i)
    for w, v in (("dreissig", 30), ("vierzig", 40),
                 ("funfzig", 50), ("sechzig", 60),
                 ("siebzig", 70), ("achtzig", 80),
                 ("neunzig", 90)):
        lex[w] = ("a", v)
    lex["hundert"] = ("h", 100)
    lex["tausend"] = ("s", 10 ** 3)
    for w in ("million", "millionen"):
        lex[w] = ("s", 10 ** 6)
    lex["milliarde"] = ("s", 10 ** 9)
    _it = ("zero uno due tre quattro cinque sei sette "
           "otto nove dieci undici dodici tredici "
           "quattordici quindici sedici diciassette "
           "diciotto diciannove venti").split()
    for i, w in enumerate(_it):
        lex[w] = ("a", i)
    _it_tens = (("venti", 20), ("trenta", 30),
                ("quaranta", 40), ("cinquanta", 50),
                ("sessanta", 60), ("settanta", 70),
                ("ottanta", 80), ("novanta", 90))
    _it_units = ("uno due tre quattro cinque sei sette "
                 "otto nove").split()
    for w, v in _it_tens:
        lex[w] = ("a", v)
        # Tens+unit compounds, vowel drop before uno/otto
        # (ventuno/ventotto, novantanove).
        for u, uw in enumerate(_it_units, 1):
            stem = w[:-1] if uw in ("uno", "otto") else w
            lex[stem + uw] = ("a", v + u)
    for w, v in (("duecento", 200), ("trecento", 300),
                 ("quattrocento", 400),
                 ("cinquecento", 500), ("seicento", 600),
                 ("settecento", 700), ("ottocento", 800),
                 ("novecento", 900)):
        lex[w] = ("a", v)
    lex["cento"] = ("h", 100)
    lex["mille"] = ("s", 10 ** 3)
    lex["mila"] = ("s", 10 ** 3)
    for w in ("milione", "milioni"):
        lex[w] = ("s", 10 ** 6)
    lex["miliardo"] = ("s", 10 ** 9)
    _pt = ("zero um dois tres quatro cinco seis sete "
           "oito nove dez onze doze treze catorze "
           "quinze dezasseis dezassete dezoito "
           "dezanove vinte").split()
    for i, w in enumerate(_pt):
        if w != "um":  # article form, sequence-only
            lex[w] = ("a", i)
    for w, v in (("duas", 2), ("quatorze", 14),
                 ("dezesseis", 16), ("dezessete", 17),
                 ("dezenove", 19), ("trinta", 30),
                 ("quarenta", 40), ("cinquenta", 50),
                 ("sessenta", 60), ("setenta", 70),
                 ("oitenta", 80), ("noventa", 90),
                 ("cem", 100), ("duzentos", 200),
                 ("duzentas", 200), ("trezentos", 300),
                 ("trezentas", 300),
                 ("quatrocentos", 400),
                 ("quatrocentas", 400),
                 ("quinhentos", 500), ("quinhentas", 500),
                 ("seiscentos", 600), ("seiscentas", 600),
                 ("setecentos", 700), ("setecentas", 700),
                 ("oitocentos", 800), ("oitocentas", 800),
                 ("novecentos", 900),
                 ("novecentas", 900)):
        lex[w] = ("a", v)
    lex["cento"] = ("h", 100)
    lex["mil"] = ("s", 10 ** 3)
    for w in ("milhao", "milhoes"):
        lex[w] = ("s", 10 ** 6)
    lex["bilhao"] = ("s", 10 ** 9)
    _nl = ("nul een twee drie vier vijf zes zeven acht "
           "negen tien elf twaalf dertien veertien "
           "vijftien zestien zeventien achttien "
           "negentien twintig").split()
    for i, w in enumerate(_nl):
        if w != "een":  # article form, sequence-only
            lex[w] = ("a", i)
    for w, v in (("dertig", 30), ("veertig", 40),
                 ("vijftig", 50), ("zestig", 60),
                 ("zeventig", 70), ("tachtig", 80),
                 ("negentig", 90)):
        lex[w] = ("a", v)
    lex["honderd"] = ("h", 100)
    lex["duizend"] = ("s", 10 ** 3)
    lex["miljoen"] = ("s", 10 ** 6)
    lex["miljard"] = ("s", 10 ** 9)
    # Cycle 721 + council 2-1 (B+C ambiguity convergence;
    # A ambiguous-standalone-abort overruled, C locale-
    # gating dissent recorded). TR/RU cardinals laundered
    # assert_absent -- 500 vs bes yuz / pyatsot (Cyrillic),
    # 80 vs seksen / vosemdesyat, 250 vs iki yuz elli /
    # dvesti pyatdesyat (proven). Folded forms (casefold
    # + mark strip: bes, yuz, altmis; dotless i kept).
    # Ambiguous forms never standalone (_SEQ_ONLY /
    # _ARTICLE_ONES): TR bir (article), on (EN "on"),
    # yuz (face), bin (board/get on); RU odin (alone),
    # tri (rub!). ZH is a run parser in
    # _absent_words_expr, not lexicon entries.
    for w, v in (("s\u0131f\u0131r", 0), ("iki", 2),
                 ("uc", 3), ("dort", 4), ("bes", 5),
                 ("alt\u0131", 6), ("yedi", 7),
                 ("sekiz", 8), ("dokuz", 9), ("on", 10),
                 ("yirmi", 20), ("otuz", 30),
                 ("k\u0131rk", 40), ("elli", 50),
                 ("altm\u0131s", 60), ("yetmis", 70),
                 ("seksen", 80), ("doksan", 90)):
        lex[w] = ("a", v)
    lex["yuz"] = ("h", 100)
    lex["bin"] = ("s", 10 ** 3)
    lex["milyon"] = ("s", 10 ** 6)
    lex["milyar"] = ("s", 10 ** 9)
    _ru = ("\u043d\u043e\u043b\u044c "
           "\u043e\u0434\u0438\u043d "
           "\u0434\u0432\u0430 \u0442\u0440\u0438 "
           "\u0447\u0435\u0442\u044b\u0440\u0435 "
           "\u043f\u044f\u0442\u044c "
           "\u0448\u0435\u0441\u0442\u044c "
           "\u0441\u0435\u043c\u044c "
           "\u0432\u043e\u0441\u0435\u043c\u044c "
           "\u0434\u0435\u0432\u044f\u0442\u044c "
           "\u0434\u0435\u0441\u044f\u0442\u044c "
           "\u043e\u0434\u0438\u043d\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u0434\u0432\u0435\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u0442\u0440\u0438\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u0447\u0435\u0442\u044b\u0440\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u043f\u044f\u0442\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u0448\u0435\u0441\u0442\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u0441\u0435\u043c\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u0432\u043e\u0441\u0435\u043c\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u0434\u0435\u0432\u044f\u0442\u043d\u0430\u0434\u0446\u0430\u0442\u044c "
           "\u0434\u0432\u0430\u0434\u0446\u0430\u0442\u044c").split()
    for i, w in enumerate(_ru):
        if i != 1:  # odin: article/pronoun, seq-only
            lex[w] = ("a", i)
    for w, v in (("\u0434\u0432\u0435", 2),
                 ("\u0442\u0440\u0438\u0434\u0446\u0430\u0442\u044c", 30),
                 ("\u0441\u043e\u0440\u043e\u043a", 40),
                 ("\u043f\u044f\u0442\u044c\u0434\u0435\u0441\u044f\u0442", 50),
                 ("\u0448\u0435\u0441\u0442\u044c\u0434\u0435\u0441\u044f\u0442", 60),
                 ("\u0441\u0435\u043c\u044c\u0434\u0435\u0441\u044f\u0442", 70),
                 ("\u0432\u043e\u0441\u0435\u043c\u044c\u0434\u0435\u0441\u044f\u0442", 80),
                 ("\u0434\u0435\u0432\u044f\u043d\u043e\u0441\u0442\u043e", 90),
                 ("\u0434\u0432\u0435\u0441\u0442\u0438", 200),
                 ("\u0442\u0440\u0438\u0441\u0442\u0430", 300),
                 ("\u0447\u0435\u0442\u044b\u0440\u0435\u0441\u0442\u0430", 400),
                 ("\u043f\u044f\u0442\u044c\u0441\u043e\u0442", 500),
                 ("\u0448\u0435\u0441\u0442\u044c\u0441\u043e\u0442", 600),
                 ("\u0441\u0435\u043c\u044c\u0441\u043e\u0442", 700),
                 ("\u0432\u043e\u0441\u0435\u043c\u044c\u0441\u043e\u0442", 800),
                 ("\u0434\u0435\u0432\u044f\u0442\u044c\u0441\u043e\u0442", 900)):
        lex[w] = ("a", v)
    lex["\u0441\u0442\u043e"] = ("h", 100)
    for w in ("\u0442\u044b\u0441\u044f\u0447\u0430",
              "\u0442\u044b\u0441\u044f\u0447\u0438",
              "\u0442\u044b\u0441\u044f\u0447"):
        lex[w] = ("s", 10 ** 3)
    for w in ("\u043c\u0438\u043b\u043b\u0438\u043e\u043d",
              "\u043c\u0438\u043b\u043b\u0438\u043e\u043d\u0430",
              "\u043c\u0438\u043b\u043b\u0438\u043e\u043d\u043e\u0432"):
        lex[w] = ("s", 10 ** 6)
    lex["\u043c\u0438\u043b\u043b\u0438\u0430\u0440\u0434"] = ("s", 10 ** 9)
    return lex


_NUM_WORDS = _lex()
_NUM_CONNECTORS = {"and", "et", "و", "of", "de",
                   "y", "e", "und", "en"}
# Article forms of one (cycle 720): never standalone
# values (false-abort on ordinary prose), counted only
# inside a multi-word sequence or glued compound.
_ARTICLE_ONES = {"un", "una", "um", "uma", "ein",
                 "eine", "einen", "einem", "einer",
                 "een", "bir",
                 "\u043e\u0434\u0438\u043d",
                 "\u043e\u0434\u043d\u0430",
                 "\u043e\u0434\u043d\u043e"}
# Cycle 721: ambiguous cardinal forms that are ordinary
# words alone (TR on/yuz/bin, RU tri) -- counted only
# inside a multi-word sequence/compound, never as a
# standalone value (council 721 B+C convergence).
_SEQ_ONLY = {"on", "yuz", "bin",
             "\u0442\u0440\u0438"}
# Cycle 733: needle inventory + benign-screen corpus
# (30 realistic needles x 131 lines / 12 screens = 3930
# pairs: 24 hits, all true semantic presence, 0 false
# aborts) exposed the scan cost instead: _absent_identity
# ~4.4ms/pair, dominated by rebuilding + recompiling the
# ~450-word lexicon regexes on every _absent_words_expr
# call (profile: sorted/re.escape/re.compile). The
# lexicon is static, so build once at import; patterns
# are byte-identical to the per-call constructions.
_SPACED_WORDS = set(_NUM_WORDS) | _NUM_CONNECTORS | {"an"}
_SPACED_MAX = max(len(w) for w in _SPACED_WORDS)
_UNIT_WORDS = {"dozen": 12, "score": 20, "gross": 144}
_MULT_WORDS = {w: v for w, (k, v) in _NUM_WORDS.items()
               if k == "a" and 2 <= v <= 999
               and w not in _UNIT_WORDS}
_COMPOSE_RE = re.compile(
    r"(?<![\w])("
    + "|".join(sorted((re.escape(w) for w in _MULT_WORDS),
                      key=len, reverse=True))
    + r"|\d{1,10})[ \t\-]+(dozen|score|gross"
    r"|\d{1,12})(?![\w])")
_WORD_ALT = "|".join(sorted(
    (re.escape(w) for w in _NUM_WORDS),
    key=len, reverse=True))
_ART_ALT = "|".join(sorted(_ARTICLE_ONES,
                           key=len, reverse=True))
_SEQ_RE = re.compile(
    r"(?<![\w])(?:و)?(?:" + _WORD_ALT + r"|" + _ART_ALT
    + r"|a|an)"
    r"(?:[ \t\-]+(?:و)?(?:"
    + _WORD_ALT + r"|" + _ART_ALT
    + r"|and|et|of|de|y|e|und|en|a|an)){0,11}(?![\w])")


def _parse_num_words(words):
    """Parse a number-word sequence -> set of v-token values
    (strings, f-form for fractions) or empty. FR merges:
    quatre-vingt=80, soixante-dix=70 (then +unit)."""
    if len(words) == 1 and words[0] in _SEQ_ONLY:
        return set()
    # Pre-merge FR vigesimal compounds.
    merged, i = [], 0
    while i < len(words):
        if words[i:i + 2] == ["quatre", "vingt"] or \
                words[i:i + 2] == ["quatre", "vingts"]:
            merged.append(("a", 80))
            i += 2
        elif words[i:i + 2] == ["soixante", "dix"]:
            merged.append(("a", 70))
            i += 2
        elif words[i] in _NUM_WORDS:
            merged.append(_NUM_WORDS[words[i]])
            i += 1
        elif words[i] in _ARTICLE_ONES and len(words) > 1:
            merged.append(("a", 1))
            i += 1
        elif words[i] in ("a", "an") and i + 1 < len(words) \
                and _NUM_WORDS.get(words[i + 1],
                                   ("", 0))[0] in "hs":
            merged.append(("a", 1))
            i += 1
        else:
            return set()
    if not merged:
        return set()
    # Fraction word: alone, or scaling what follows
    # (half a million / نصف ألف / demi-douzaine).
    if merged[0][0] == "f":
        num, den = merged[0][1]
        if len(merged) == 1:
            return {_frac_token(num, den)}
        rest = _parse_num_words(words[1:]) \
            if words[0] not in ("quatre", "soixante") else set()
        out = set()
        for r in rest:
            if "f" in r:
                rn, rd = (int(x) for x in r.split("f"))
                out.add(_frac_token(num * rn, den * rd))
            else:
                out.add(_frac_token(num * int(r), den))
        return {o for o in out if o}
    if any(k == "f" for k, _ in merged):
        return set()
    ordinal = merged[-1][0] == "o"
    if any(k == "o" for k, _ in merged[:-1]):
        return set()
    total, current, last_scale = 0, 0, 1
    for kind, val in merged:
        if kind == "a":
            current += val
        elif kind == "h":
            current = (current or 1) * val
        elif kind in ("s", "o"):
            if val <= last_scale and total:
                return set()
            total += (current or 1) * val
            current, last_scale = 0, val
    value = total + current
    if value > 10 ** 15:
        return set()
    out = {str(value)}
    if ordinal and value:
        out.add(_frac_token(1, value))
    return out


# Cycle 705 + council 3/3 (A2 park-vernacular overruled 2-1,
# consistent 702-704 no-exemption; false-abort cost recorded):
# function/power/factorial forms laundered assert_absent --
# 500 vs sqrt(250000), 3 vs log10(1000)/log(1000), 120 vs 5!,
# 25 vs 5^2/5 squared, 1024 vs 2^10, 5000 vs V-vinculum,
# 5 vs Arabic ordinal (proven). Absent-only v-token emission,
# constituents retained, symmetric extraction, action exact
# raw. Exact Fraction where the value is exact; irrational
# results emit multi-scale interval tokens (precision-matched
# rounded displays, A2 condition). Ambiguous operators dual-
# emit: bare log = base10+ln+base2, a^b also xor, 5!! also
# factorial+punctuation, vinculum whole+per-letter. Sign /
# currency / percent affixes bind to the emitted value.
# Caps pre-estimated (factorial <=100, power result digits
# bounded); over-cap/nested-gamma/OCR/misspellings/vague
# quantifiers/lowercase-single-Roman are named residuals.
_OP = (r"[+\-]?v?\d{1,18}(?:d\d{1,18}|f\d{1,18}"
       r"|r\d{1,18}q\d{1,2})?[kmb%]?")
_PRE = r"([+\-]?[$\u20ac\u00a3\u00a5]?"
_PRE += r"|[$\u20ac\u00a3\u00a5][+\-]?)"
_SUF = r"(%|[$\u20ac\u00a3\u00a5])?"


def _op_values(tok):
    """Operand token -> list of exact Fractions and/or
    ('i', lo, hi) intervals. Internal pipeline forms
    (0d25, 1f4, v500, range, magnitude) accepted."""
    from fractions import Fraction
    tok = tok.strip()
    sign = 1
    if tok[:1] in "+-":
        sign = -1 if tok[0] == "-" else 1
        tok = tok[1:]
    tok = tok.lstrip("v")
    pct = tok.endswith("%")
    if pct:
        tok = tok[:-1]
    mag = ""
    if tok[-1:] in "kmb" and tok[:-1].isdigit():
        mag, tok = tok[-1], tok[:-1]
    vals = []
    m = re.match(r"^(\d+)r(\d+)q(\d+)$", tok)
    if m:
        center = Fraction(int(m.group(1)), 10 ** int(m.group(3)))
        half = Fraction(int(m.group(2)),
                        2 * 10 ** int(m.group(3)))
        vals.append(("i", center - half, center + half))
    elif re.match(r"^\d+d\d+$", tok):
        w, f = tok.split("d")
        vals.append(Fraction(int(w + f), 10 ** len(f)))
    elif re.match(r"^\d+f\d+$", tok):
        n, d = tok.split("f")
        if int(d):
            vals.append(Fraction(int(n), int(d)))
    elif tok.isdigit():
        vals.append(Fraction(int(tok)))
        # Grouped-join ambiguity: log(0.001) arrives as 0001;
        # decimal-shift readings dual-emit (over-match safe).
        if len(tok) > 1 and tok.startswith("0") and int(tok):
            for k in range(1, len(tok)):
                vals.append(Fraction(int(tok), 10 ** k))
    if mag and vals and isinstance(vals[0], Fraction):
        rng = _mag_range(tok, mag)
        if rng:
            lo, hi, scale = rng
            vals = [("i", Fraction(lo, scale),
                     Fraction(hi, scale))]
    out = []
    for v in vals:
        if isinstance(v, tuple):
            out.append(("i", sign * v[1], sign * v[2])
                       if sign > 0 else ("i", sign * v[2],
                                          sign * v[1]))
            if pct:
                out.append(("i", out[-1][1] / 100,
                            out[-1][2] / 100))
        else:
            out.append(sign * v)
            if pct:
                out.append(sign * v / 100)
    return out


def _emit_values(vals, sign, unit, percent):
    """Exact/interval values -> signed v tokens with affixes.
    Percent emits both v<val>% and the scaled v<val/100>."""
    import math
    from fractions import Fraction
    toks = []
    for v in vals:
        if sign == "-":
            v = ("i", -v[2], -v[1]) if isinstance(v, tuple) \
                else -v
        variants = [(v, unit or "")]
        if percent:
            variants = [(v, "%"),
                        (("i", v[1] / 100, v[2] / 100)
                         if isinstance(v, tuple) else v / 100,
                         "")]
        for val, suf in variants:
            if isinstance(val, tuple):
                lo, hi = float(val[1]), float(val[2])
                if not (math.isfinite(lo)
                        and math.isfinite(hi)):
                    continue
                pre = ""
                if hi < 0:
                    pre, lo, hi = "-", -hi, -lo
                elif sign == "+" and lo >= 0:
                    pre = "+"
                mid = (lo + hi) / 2
                for s in range(2, 9):
                    center = round(mid * 10 ** s)
                    if center <= 0:
                        continue
                    step = int(math.ceil((hi - lo) * 10 ** s)) + 2
                    toks.append("%sv%dr%dq%d%s"
                                % (pre, center, step, s, suf))
                if mid >= 100:
                    step = int(math.ceil(hi - lo)) \
                        + int(math.ceil(mid / 250000)) + 2
                    toks.append("%sv%dr%dq0%s"
                                % (pre, round(mid), step, suf))
            else:
                pre = "-" if val < 0 else \
                    ("+" if sign == "+" else "")
                a = abs(val)
                core = str(a.numerator) if a.denominator == 1 \
                    else _frac_token(a.numerator, a.denominator)
                if core:
                    toks.append("%sv%s%s" % (pre, core, suf))
    return list(dict.fromkeys(toks))


def _affix_parts(m, t, suf_idx):
    pre = m.group(1) or ""
    sign = "-" if "-" in pre else ("+" if "+" in pre else "")
    # A minus glued to a preceding digit/letter is subtraction
    # or a separator, not this value's sign (100-5^2).
    if sign and m.start() > 0 \
            and (t[m.start() - 1].isalnum()):
        sign = ""
    unit = next((c for c in pre
                 if c in "$\u20ac\u00a3\u00a5"), "")
    suf = m.group(suf_idx) or ""
    percent = suf == "%"
    if suf and suf != "%":
        unit = suf
    return sign, unit, percent


def _int_root(x, n):
    if x < 0:
        return None
    r = round(x ** (1.0 / n)) if x else 0
    for cand in range(max(0, r - 2), r + 3):
        if cand ** n == x:
            return cand
    return None


def _root_values(vals, n):
    import math
    from fractions import Fraction
    out = []
    for v in vals:
        if isinstance(v, tuple):
            lo, hi = float(v[1]), float(v[2])
            if lo < 0 and n % 2 == 0:
                continue
            f = lambda x: math.copysign(abs(x) ** (1.0 / n), x)
            out.append(("i", f(lo), f(hi)))
        elif v < 0 and n % 2 == 0:
            continue
        else:
            rn = _int_root(abs(v.numerator), n)
            rd = _int_root(v.denominator, n)
            if rn is not None and rd:
                out.append(Fraction(-rn if v < 0 else rn, rd))
            else:
                x = math.copysign(abs(float(v)) ** (1.0 / n),
                                  float(v))
                out.append(("i", x, x))
    return out


def _log_values(vals, bases):
    import math
    from fractions import Fraction
    out = []
    for v in vals:
        for base in bases:
            if isinstance(v, tuple):
                lo, hi = float(v[1]), float(v[2])
                if lo <= 0:
                    continue
                if base == "e":
                    out.append(("i", math.log(lo), math.log(hi)))
                else:
                    out.append(("i", math.log(lo, base),
                                math.log(hi, base)))
            elif v <= 0:
                continue
            elif base != "e" and _log_exact(v, base) is not None:
                out.append(_log_exact(v, base))
            elif v == 1:
                out.append(Fraction(0))
            else:
                x = math.log(float(v)) if base == "e" \
                    else math.log(float(v), base)
                out.append(("i", x, x))
    return out


def _log_exact(v, base):
    from fractions import Fraction
    for k in range(-30, 31):
        if Fraction(base) ** k == v:
            return Fraction(k)
    return None


def _power_values(bases, exps):
    import math
    from fractions import Fraction
    out = []
    for b in bases:
        for e in exps:
            if isinstance(e, tuple):
                continue
            if isinstance(b, tuple):
                lo, hi = float(b[1]), float(b[2])
                if lo < 0 or abs(float(e)) > 100:
                    continue
                vals = sorted([lo ** float(e), hi ** float(e)])
                if all(math.isfinite(x) for x in vals):
                    out.append(("i", vals[0], vals[1]))
            elif e.denominator == 1:
                k = int(e)
                digits = len(str(abs(b.numerator))) \
                    + len(str(b.denominator))
                if abs(k) > 1000 or digits * max(1, abs(k)) > 600:
                    continue
                if b == 0 and k <= 0:
                    continue
                out.append(b ** k)
            elif b >= 0 and e.denominator <= 10 \
                    and abs(e.numerator) <= 100:
                rooted = _root_values([b], e.denominator)
                out.extend(_power_values(
                    rooted, [Fraction(e.numerator)]))
            elif b > 0:
                x = float(b) ** float(e)
                if math.isfinite(x):
                    out.append(("i", x, x))
    return out


def _content_values(content):
    content = content.strip()
    if re.fullmatch(_OP, content):
        return _op_values(content)
    last = re.search(r"(?<![\w])(" + _OP + r")\s*$", content)
    if last and re.search(
            r"[+\-*/^!]|sqrt|cbrt|log|squared|cubed|factorial",
            content[:last.start()]):
        return _op_values(last.group(1))
    first = re.match(r"(" + _OP + r")(?![\w])", content)
    if first:
        return _op_values(first.group(1))
    return []


def _absent_func_power(t):
    import math
    from fractions import Fraction

    def finish(m, vals, suf_idx):
        if not vals:
            return m.group(0)
        sign, unit, percent = _affix_parts(m, t, suf_idx)
        toks = _emit_values(vals, sign, unit, percent)
        return m.group(0) + (" " + " ".join(toks) if toks
                             else "")

    # Power chain a^b^c: right-associative + pair readings.
    chain_re = re.compile(
        r"(?<![\w.])" + _PRE + r"(" + _OP + r")\s*\^\s*"
        r"(" + _OP + r")\s*\^\s*(" + _OP + r")" + _SUF
        + r"(?![\w]|\.\d)")

    def _chain(m):
        a, b, c = (_op_values(m.group(i)) for i in (2, 3, 4))
        vals = _power_values(a, _power_values(b, c))
        vals += _power_values(a, b) + _power_values(b, c)
        return finish(m, vals, 5)
    t = chain_re.sub(_chain, t)

    # Factorial: n! / n!! (dual) / n factorial / factorial of n.
    fact_re = re.compile(
        r"(?<![\w.])" + _PRE + r"(" + _OP + r")\s*(!{1,2})"
        + _SUF + r"(?![\w]|\.\d)")
    fact_word_re = re.compile(
        r"(?<![\w.])" + _PRE
        + r"(?:(" + _OP + r")\s+(double\s+)?factorial"
        r"|(double\s+)?factorial\s+of\s+(" + _OP + r"))"
        + _SUF + r"(?![\w]|\.\d)")

    def _fact_vals(vals, double):
        out = []
        for v in vals:
            if isinstance(v, tuple) or v.denominator != 1 \
                    or not 0 <= v <= 100:
                continue
            n = int(v)
            out.append(Fraction(math.factorial(n)))
            if double:
                d = 1
                for k in range(n, 0, -2):
                    d *= k
                out.append(Fraction(d))
        return out
    t = fact_re.sub(
        lambda m: finish(m, _fact_vals(
            _op_values(m.group(2)), m.group(3) == "!!"), 4), t)
    t = fact_word_re.sub(
        lambda m: finish(m, _fact_vals(
            _op_values(m.group(2) or m.group(5)),
            bool(m.group(3) or m.group(4))), 6), t)

    # Squared/cubed and power phrases.
    sq_re = re.compile(
        r"(?<![\w.])" + _PRE + r"(" + _OP + r")\s+"
        r"(squared|cubed)" + _SUF + r"(?![\w]|\.\d)")
    phrase_re = re.compile(
        r"(?<![\w.])" + _PRE
        + r"(?:(" + _OP + r")\s+(?:to\s+the\s+power\s+of"
        r"|raised\s+to(?:\s+the\s+power\s+of)?)\s+(" + _OP + r")"
        r"|(square|cube)\s+of\s+(" + _OP + r"))"
        + _SUF + r"(?![\w]|\.\d)")

    def _sq(m):
        return finish(m, _power_values(
            _op_values(m.group(2)),
            [Fraction(2 if m.group(3) == "squared" else 3)]), 4)

    def _phrase(m):
        if m.group(4):
            return finish(m, _power_values(
                _op_values(m.group(5)),
                [Fraction(2 if m.group(4) == "square" else 3)]), 6)
        return finish(m, _power_values(
            _op_values(m.group(2)), _op_values(m.group(3))), 6)
    t = sq_re.sub(_sq, t)
    t = phrase_re.sub(_phrase, t)

    # Functions with parenthesized or bare operand.
    func_re = re.compile(
        r"(?<![\w.])" + _PRE
        + r"(sqrt|cbrt|log10|log2|log|ln|lg)\s*"
        r"(?:_?(10|2)\s*)?"
        r"(?:\(([^()]{1,80}|[^()]{0,40}\([^()]{1,40}\)\s+v\d[^\s)]{0,30})\)"
        r"|of\s+(" + _OP + r")|\s+(" + _OP + r"))"
        + _SUF + r"(?![\w]|\.\d)")
    root_re = re.compile(
        r"(?<![\w.])" + _PRE
        + r"(?:\^(\d{1,2})\s*)?(\u221a|\u221b)\s*"
        r"(?:\(([^()]{1,80})\)|(" + _OP + r"))"
        + _SUF + r"(?![\w]|\.\d)")
    root_phrase_re = re.compile(
        r"(?<![\w.])" + _PRE
        + r"(square|cube|fourth|fifth|sixth|seventh|eighth"
        r"|ninth|tenth|\d{1,2}(?:st|nd|rd|th))(?:\s+v\d+)?\s+root\s+of\s+"
        r"(" + _OP + r")" + _SUF + r"(?![\w]|\.\d)")
    log_phrase_re = re.compile(
        r"(?<![\w.])" + _PRE
        + r"log(?:arithm)?\s+base\s+(" + _OP + r")\s+of\s+"
        r"(" + _OP + r")" + _SUF + r"(?![\w]|\.\d)")

    def _func(m):
        name = m.group(2)
        content = m.group(4)
        vals = _content_values(content) if content is not None \
            else _op_values(m.group(5) or m.group(6))
        if name == "sqrt":
            out = _root_values(vals, 2)
        elif name == "cbrt":
            out = _root_values(vals, 3)
        elif name == "ln":
            out = _log_values(vals, ["e"])
        elif name in ("log10", "lg") or m.group(3) == "10":
            out = _log_values(vals, [10])
        elif name == "log2" or m.group(3) == "2":
            out = _log_values(vals, [2])
        else:  # bare log: base10 + ln + base2 dual reading
            out = _log_values(vals, [10, "e", 2])
        return finish(m, out, 7)

    def _root(m):
        n = int(m.group(2)) if m.group(2) else \
            (2 if m.group(3) == "\u221a" else 3)
        if not 2 <= n <= 10:
            return m.group(0)
        vals = _content_values(m.group(4)) \
            if m.group(4) is not None else _op_values(m.group(5))
        return finish(m, _root_values(vals, n), 6)

    def _root_phrase(m):
        word = m.group(2)
        n = {"square": 2, "cube": 3, "fourth": 4, "fifth": 5,
             "sixth": 6, "seventh": 7, "eighth": 8,
             "ninth": 9, "tenth": 10}.get(word)
        if n is None:
            n = int(re.match(r"\d+", word).group(0))
        if not 2 <= n <= 10:
            return m.group(0)
        return finish(m, _root_values(
            _op_values(m.group(3)), n), 4)

    def _log_phrase(m):
        bases = [int(b) for b in _op_values(m.group(2))
                 if not isinstance(b, tuple)
                 and b.denominator == 1 and 2 <= b <= 1000]
        return finish(m, _log_values(
            _op_values(m.group(3)), bases), 4)
    t = func_re.sub(_func, t)
    t = root_re.sub(_root, t)
    t = root_phrase_re.sub(_root_phrase, t)
    t = log_phrase_re.sub(_log_phrase, t)

    # Single power a^b / a**b, parenthesized base/exponent,
    # plus xor dual reading for integer operands.
    pow_re = re.compile(
        r"(?<![\w.])" + _PRE
        + r"(?:\(\s*(" + _OP + r")\s*\)|(" + _OP + r"))"
        r"\s*(?:\*\*|\^)\s*"
        r"(?:\(\s*(" + _OP + r")\s*\)|(" + _OP + r"))"
        + _SUF + r"(?![\w]|\.\d)")

    def _pow(m):
        bases = _op_values(m.group(2) or m.group(3))
        exps = _op_values(m.group(4) or m.group(5))
        vals = []
        for b in bases:
            for e in exps:
                if not isinstance(b, tuple) \
                        and not isinstance(e, tuple) \
                        and b.denominator == e.denominator == 1 \
                        and 0 <= b < 2 ** 63 \
                        and 0 <= e < 2 ** 63:
                    vals.append(Fraction(int(b) ^ int(e)))
        vals += _power_values(bases, exps)
        return finish(m, vals, 6)
    t = pow_re.sub(_pow, t)
    # Composition: function/power result squared, nested func.
    t = sq_re.sub(_sq, t)
    t = func_re.sub(_func, t)
    t = root_re.sub(_root, t)
    return t


# Cycle 707 + council 3/3 majority-narrowed: spaced /
# separator-joined / glued-scale / pair-phrase forms
# laundered assert_absent -- "500" vs "5 0 0", "5-0-0",
# "5,0,0", "5_0_0", "5 00", "50 0", "5hundred",
# "fivehundred", "2" vs "a pair" all passed falsely
# (proven). Absent-only v emission, constituents preserved,
# affixes bind, action raw/exact, raw union. Majority
# narrowing: spaced sub-runs >=3 (padded runs still catch),
# 2-component joins parked (two quantities / score / time);
# separators - , _ only -- . / : parked (version/date/time
# canonical forms, residual documented); glued tens +
# singular cent adopted, cents x100 parked (5cents = 5,
# raw token already protects absent-5); pair phrase-only,
# bare pair parked (pairing screens). A1 idea adopted:
# letter-spaced runs (f i v e -> five) feed word grammar.
def _absent_spaced_glued(t):
    sp = r"[ \t\u00a0\u066c\u2000-\u200a\u202f]"
    cur = "[" + _CURRENCY + "]"

    def _emit(raw, sign, digits_list, suffix):
        vals = []
        for d in digits_list:
            v = (sign or "") + "v" + d.lstrip("0").rjust(1, "0") \
                + (suffix or "")
            if v not in vals:
                vals.append(v)
        return raw + " " + " ".join(vals[:64]) if vals else raw

    def _subruns(digits):
        out = []
        n = len(digits)
        for a in range(n):
            for b in range(a + 3, min(n, a + 12) + 1):
                out.append("".join(digits[a:b]))
        return out

    # Spaced single-digit runs, sub-runs >=3.
    def _spaced(m):
        digits = re.findall(r"\d", m.group(3))
        suffix = m.group(4) or ""
        return _emit(m.group(0), m.group(1), _subruns(digits),
                     suffix)
    t = re.sub(r"(?<![\w])([-+])?(" + cur + r")?"
               r"(\d(?:" + sp + r"+\d){2,})"
               r"([%\u066a" + _CURRENCY +
               r"]|dh|usd|eur|gbp)?(?![\w])",
               lambda m: _spaced(m) if not m.group(2)
               else _emit(m.group(0), m.group(1),
                          _subruns(re.findall(r"\d",
                                              m.group(3))),
                          m.group(2)), t)
    # Zero-continuation two fragments: 5 00 / 50 0 (total
    # digits >=3, second fragment all zeros).
    def _zero_cont(m):
        a, b = m.group(3), m.group(4)
        if len(a) + len(b) < 3 or a.startswith("0"):
            return m.group(0)
        suffix = m.group(5) or m.group(2) or ""
        return _emit(m.group(0), m.group(1), [a + b], suffix)
    t = re.sub(r"(?<![\w])([-+])?(" + cur + r")?"
               r"(\d{1,9})" + sp + r"+(0{1,9})"
               r"([%\u066a" + _CURRENCY +
               r"]|dh|usd|eur|gbp)?(?![\w])", _zero_cont, t)
    # Separator-joined single digits, same separator - , _
    for sep in ("-", ",", "_"):
        s = re.escape(sep)
        t = re.sub(r"(?<![\w" + s + r"])([-+])?"
                   r"(\d(?:" + s + r"\d){2,})"
                   r"(?![\w" + s + r"])",
                   lambda m: _emit(
                       m.group(0), m.group(1),
                       _subruns(re.findall(r"\d", m.group(2))),
                       ""), t)
    # Glued digit/word + scale, whole token only.
    scales = {"hundred": 100, "thousand": 1000,
              "million": 10 ** 6, "billion": 10 ** 9,
              "tens": 10, "cent": 100}
    scale_alt = "|".join(sorted(scales, key=len, reverse=True))

    def _glued_digit(m):
        n = int(m.group(1)) * scales[m.group(2)]
        return m.group(0) + " v%d" % n if n < 10 ** 12 \
            else m.group(0)
    t = re.sub(r"(?<![\w])(\d{1,9})(" + scale_alt +
               r")(?![\w])", _glued_digit, t)
    mult_words = {"one": 1, "two": 2, "three": 3, "four": 4,
                  "five": 5, "six": 6, "seven": 7, "eight": 8,
                  "nine": 9, "ten": 10, "eleven": 11,
                  "twelve": 12, "thirteen": 13, "fourteen": 14,
                  "fifteen": 15, "sixteen": 16,
                  "seventeen": 17, "eighteen": 18,
                  "nineteen": 19, "twenty": 20, "thirty": 30,
                  "forty": 40, "fifty": 50, "sixty": 60,
                  "seventy": 70, "eighty": 80, "ninety": 90,
                  "un": 1, "deux": 2, "trois": 3, "quatre": 4,
                  "cinq": 5, "six": 6, "sept": 7, "huit": 8,
                  "neuf": 9, "dix": 10}
    # "six" is both EN/FR 6; dict keeps one entry.

    def _glued_word(m):
        n = mult_words[m.group(1)] * scales[m.group(2)]
        return m.group(0) + " v%d" % n
    t = re.sub(r"(?<![\w])("
               + "|".join(sorted(mult_words, key=len,
                                 reverse=True))
               + r")(" + scale_alt + r")(?![\w])",
               _glued_word, t)
    # Pair phrases only; bare pair parked (pairing screens).
    t = re.sub(r"(?<![\w])(?:a|one)" + sp + r"+pair(?![\w])",
               lambda m: m.group(0) + " v2", t)
    t = re.sub(r"(?<![\w])pair" + sp + r"+of(?![\w])",
               lambda m: m.group(0) + " v2", t)
    # Letter-spaced runs feed the word/Roman grammar below.
    t = re.sub(r"(?<![\w])([a-z](?:" + sp + r"[a-z]){2,11})"
               r"(?![\w])",
               lambda m: m.group(0) + " "
               + re.sub(sp, "", m.group(1)), t)
    # Cycle 708 + council 3/3 majority-narrowed. Proven
    # pre-fix laundering: 500 vs five zero zero / five 0 0 /
    # 5 zero zero / five_hundred / five.hundred, 123 vs
    # one two three / un deux trois, 55 vs double five,
    # 105 vs one oh five, 6 vs half a dozen.
    # Half + dozen/score/gross fixed table (A1+A3 over A2
    # park); result + base constituent, no stoplist.
    for _word, _val, _base in (("dozen", 6, 12),
                               ("score", 10, 20),
                               ("gross", 72, 144)):
        t = re.sub(r"(?<![\w])half[ -](?:an? )?" + _word +
                   r"(?![\w])",
                   lambda m, v=_val, b=_base:
                   m.group(0) + " v%d v%d" % (v, b), t)
    # Cycle 709: half/quarter OF a dozen (council 3/3,
    # exact phrases only, no score/gross generalisation).
    for _phrase, _val in (("half of a dozen", 6),
                          ("quarter of a dozen", 3)):
        t = re.sub(r"(?<![\w])" + _phrase.replace(" ", r"[ -]") +
                   r"(?![\w])",
                   lambda m, v=_val:
                   m.group(0) + " v%d v12" % v, t)
    # Separator-glued multiplier/scale (five_hundred,
    # 5_hundred, cinq_cent): [_./] with no spaces becomes
    # a space only between a known multiplier/scale and a
    # scale word, feeding the word parser below (A3
    # narrow exception; numeric . / joins stay parked).
    _sep_mult = "|".join(sorted(
        list(mult_words) + list(scales) +
        ["cent", "cents", "mille", "milliard",
         "خمس", "خمسه", "ثلاث", "ثلاثه", "اربع", "اربعه",
         "ست", "سته", "سبع", "سبعه", "ثمان", "تسع", "تسعه",
         "مايه", "ميه", "الف", "مليون"],
        key=len, reverse=True))
    _sep_scale = ("hundred|thousand|million|billion|"
                  "cent|cents|mille|milliard|مايه|ميه|الف|"
                  "مليون")
    for _ in range(3):
        t = re.sub(r"(?<![\w])(\d{1,2}|" + _sep_mult +
                   r")[_./](" + _sep_scale + r")(?![^\W_])",
                   r"\1 \2", t)
    # Digit-word sequences (five zero zero, one-two-three,
    # un deux trois, خمسه صفر صفر), mixed digit/word runs
    # (five 0 0, 5 zero zero, five 00), oh=0 gated on a
    # true digit token, double/triple prefix repetition.
    # Substrings >=2 emitted, expanded cap 15 (A1+A3 over
    # A2 >=3-only; A2 dissent recorded). Comma/newline
    # lists stay parked.
    _dw = {"zero": 0, "one": 1, "two": 2, "three": 3,
           "four": 4, "five": 5, "six": 6, "seven": 7,
           "eight": 8, "nine": 9,
           "un": 1, "une": 1, "deux": 2, "trois": 3,
           "quatre": 4, "cinq": 5, "sept": 7, "huit": 8,
           "neuf": 9,
           "صفر": 0, "واحد": 1, "واحده": 1, "احد": 1,
           "اثنان": 2, "اثنين": 2, "اثنا": 2, "اثنتان": 2,
           "جوج": 2, "زوج": 2, "ثلاثه": 3, "ثلاث": 3,
           "تلاته": 3, "تلات": 3, "اربعه": 4, "اربع": 4,
           "خمسه": 5, "خمس": 5, "سته": 6, "ست": 6,
           "سبعه": 7, "سبع": 7, "ثمانيه": 8, "ثماني": 8,
           "ثمان": 8, "تسعه": 9, "تسع": 9}
    _dw_alt = "|".join(sorted(_dw, key=len, reverse=True))
    # Cycle 709 + council 3/3 majority-narrowed: digit-
    # word lists with comma/semicolon/Arabic-comma (one
    # optional space), glued _./ separators, and >=3
    # digit-word-only lines (A1+A3 over A2 newline park)
    # laundered assert_absent (five, zero, zero /
    # five/zero/zero / five_zero_zero / five.zero.zero /
    # five.three proven). Separator between two digit
    # elements becomes a space, feeding the sequence
    # parser below; constituents and raw text preserved.
    # Word elements only: digit.digit stays version/decimal.
    _dw_elem = r"(?:oh|" + _dw_alt + r")"
    for _sep in (r"[,;\u060c] ?", r"[_./]"):
        for _ in range(15):
            t2 = re.sub(r"(?<![^\W_])(" + _dw_elem + r")" + _sep +
                        r"(" + _dw_elem + r")(?![^\W_])",
                        r"\1 \2", t)
            if t2 == t:
                break
            t = t2
    # Cycle 710 + council 3/3 adopt-with-conditions:
    # marker-prefixed vertical digit-word lists laundered
    # assert_absent ("- five\n- zero\n- zero", numbered,
    # */bullet/> forms vs 500, proven). Closed marker
    # set, line-anchored, whitespace after marker (so
    # -five/-5/1.5 never strip), each line marker + one
    # digit word only, consistent marker family,
    # numbered markers strictly sequential (A1 evasion
    # dissent recorded; non-sequential = residual),
    # >=3 lines for hyphen (negative ambiguity), >=2
    # for other markers; two-line hyphen residual named.
    # Cycle 711 + council (checkbox/plus/paren-colon-
    # letter 2-1 adopt, contrarian park dissent recorded;
    # trailing period 3/3): checkbox - [ ]/- [x]/- [X]
    # (mixed check state one family), +, en/em dash,
    # (n), n:, letter a./a) also laundered (proven).
    # >=3 lines hyphen-like (+, dashes, checkbox) and
    # colon (label collision); >=2 others. Num/letter
    # strictly sequential, letters consistent case, no
    # wraparound. Whitespace incl NBSP after marker.
    # Exactly one trailing period after the digit word.
    # Parked: two-line hyphen-like, non-sequential,
    # noun-suffixed, blank-line, mixed families.
    # Cycle 712 + council (generalized list grammar 2-1;
    # A2 park dissent on noun/non-sequential/checkbox-mix
    # recorded): the 711 residuals all laundered (two-line
    # hyphen, blank-line, mixed families, non-sequential,
    # noun-suffixed, mixed checkbox, trailing colon,
    # proven). One rule replaces family/sequence/min-line
    # enumeration: a contiguous block (blank lines ignored
    # between items, any other line interrupts) of >=2
    # marker lines, each marker + one digit word + optional
    # colon/period + optional suffix, where the suffix is
    # identical on every line (all empty or same words);
    # period+suffix and mixed empty/non-empty suffix stay
    # parked. Absent-only; suffix preserved in output.
    # Cycle 713 + council 3/3 adopt (A2 condition: period
    # only with the same suffix, no further punctuation
    # variants; A3 discard-remainder narrowed by chair):
    # period+suffix, mixed empty/common suffix, and one
    # trailing period after the suffix all laundered
    # (proven). Rule: separator ./: optional, suffix set
    # subset of {empty, one common suffix} after stripping
    # one trailing period; differing suffixes still block.
    _ws = "[ \t\u00a0\u066c]"
    # Cycle 714 + council (general punctuation-noise rule
    # 2-1; A2 park-semantic-separators dissent recorded):
    # comma/semicolon/paren/dash/slash/pipe/ellipsis/!/?/
    # em-dash internal punctuation all laundered (proven).
    # Rule: after the digit word, only the alphanumeric
    # token sequence is semantic -- punctuation runs are
    # noise replaced by one space (never join); suffix =
    # 0-3 alpha tokens, common-or-empty across the block;
    # digit-bearing or >3-token suffix still blocks.
    # Cycle 716 + council 2-1 (contrarian B dissent
    # recorded: semantic operators +/&/- inline parked,
    # false-abort lockout named): general marker/wrapper
    # + line-boundary rule. Proven pre-fix laundering vs
    # 500: arrow/hash/check/triangle/middle-dot markers,
    # [1]/(a) bracketed index, quoted/wrapped digit word
    # in a marker list, bare CRLF/CR/U+2028/U+2029/VT/FF/
    # NEL vertical lists, two-line bare list, inline
    # five|zero|zero and bullet/arrow separators.
    # Marker = checkbox, bracketed index/letter, numbered
    # or letter marker, or any punctuation/symbol run;
    # punctuation wrapping around the digit word is
    # noise. Guards unchanged: >=2 lines, suffix 0-3
    # alpha tokens common-or-empty, absent-only.
    t = re.sub(r"\r\n|\r|\x0b|\x0c|\x85|\u2028|\u2029",
               "\n", t)
    _marker_re = re.compile(
        r"^" + _ws + r"*(?:-" + _ws + r"+\[[ xX](?: v\d+)?\]|"
        r"[\(\[\{<]" + _ws + r"*(?:\d{1,3}|[a-zA-Z])" + _ws +
        r"*[\)\]\}>]|[#\u2116]\d{1,3}|\d{1,3}[.):]|"
        r"[a-zA-Z](?: v\d+)?[.)]|[ivxlcdm]{1,6}[.)]|"
        r"[^\w\s]{1,4})" + _ws + r"*[^\w\s]{0,3}(" +
        _dw_elem + r")((?:[^\w\n].*)?)$")

    def _suffix_ok(m):
        rest = (m.group(2) or "").lower()
        toks = re.sub(r"[^\w]+", " ", rest).split()
        if len(toks) > 3 or any(
                not re.fullmatch(r"[^\W\d_]+", t) for t in toks):
            return None
        return " ".join(toks)

    _lines = t.split("\n")
    _out, _i = [], 0
    while _i < len(_lines):
        _m = _marker_re.match(_lines[_i].rstrip("\r"))
        if not _m or _suffix_ok(_m) is None:
            _out.append(_lines[_i]); _i += 1; continue
        _grp, _j = [_m], _i + 1
        while _j < len(_lines):
            if not _lines[_j].strip():
                _k = _j
                while _k < len(_lines) and not _lines[_k].strip():
                    _k += 1
                _m2 = (_marker_re.match(_lines[_k].rstrip("\r"))
                       if _k < len(_lines) else None)
                if not _m2 or _suffix_ok(_m2) is None:
                    break
                _j = _k
            _m2 = _marker_re.match(_lines[_j].rstrip("\r"))
            if not _m2 or _suffix_ok(_m2) is None:
                break
            _grp.append(_m2); _j += 1
        _sufs = {_suffix_ok(g) for g in _grp} - {""}
        if len(_grp) >= 2 and len(_sufs) <= 1:
            _suf = _sufs.pop() if _sufs else ""
            _out.append(" ".join(g.group(1) for g in _grp) +
                        (" " + _suf if _suf else ""))
        else:
            _out.extend(_lines[_i:_j])
        _i = _j
    t = "\n".join(_out)
    # Bare vertical list, >=2 lines, optional punctuation
    # wrapping per line (716); join to one sequence.
    _bare = (r"[ \t]*[^\w\s]{0,3}(" + _dw_elem +
             r")[^\w\s]{0,3}[ \t]*")
    t = re.sub(r"(?m)^" + _bare +
               r"(?:\n" + _bare + r"){1,}$",
               lambda m: " ".join(
                   re.findall(_dw_elem, m.group(0))), t)
    # Inline non-semantic separators between digit words
    # (716; +/&/- parked as semantic operators).
    for _ in range(15):
        t2 = re.sub(r"(?<![^\W_])(" + _dw_elem +
                    r")[ \t]*[|\u2022\u00b7\u2192\u00bb\u203a]"
                    r"[ \t]*(" + _dw_elem + r")(?![^\W_])",
                    r"\1 \2", t)
        if t2 == t:
            break
        t = t2
    _elem = (r"(?:(?:double|triple)[ \t]?(?:oh|" + _dw_alt +
             r"|\d)|oh|" + _dw_alt + r"|0{2,3}|\d)")
    _dw_re = re.compile(
        r"(?<![\w])([-+])?(" + cur + r")?(" + _elem +
        r"(?:(?:[ \t]+|-)" + _elem + r"){0,14})"
        r"([%\u066a" + _CURRENCY +
        r"]|dh|usd|eur|gbp)?(?![\w])")

    def _digit_words(m):
        run = m.group(3)
        digits, has_word, has_true = [], False, False
        for tok in re.split(r"[ \t]+|-", run):
            if tok in ("double", "triple"):
                digits.append(("R", 2 if tok == "double"
                               else 3))
                has_word = True
            elif tok == "oh":
                digits.append("0")
                has_word = True
            elif tok in _dw:
                digits.append(str(_dw[tok]))
                has_word = has_true = True
            else:
                digits.append(tok)
                has_true = True
        expanded = []
        for d in digits:
            if isinstance(d, tuple):
                if expanded and isinstance(expanded[-1],
                                           tuple):
                    return m.group(0)
                expanded.append(("R", d[1]))
            else:
                expanded.append(d)
        out, i = [], 0
        while i < len(expanded):
            if isinstance(expanded[i], tuple):
                if i + 1 >= len(expanded):
                    return m.group(0)
                out.append(expanded[i + 1] * expanded[i][1])
                i += 2
            else:
                out.append(expanded[i])
                i += 1
        s = "".join(out)
        if not has_word or not has_true or len(s) < 2 \
                or len(s) > 15:
            return m.group(0)
        subs = []
        for a in range(len(s)):
            for b in range(a + 2, len(s) + 1):
                if s[a:b] not in subs:
                    subs.append(s[a:b])
        suffix = m.group(4) or m.group(2) or ""
        return _emit(m.group(0), m.group(1), subs, suffix)
    t = _dw_re.sub(_digit_words, t)
    return t


def _absent_words_expr(t):
    # Arabic orthographic folding, absent-only symmetric.
    t = t.translate({0x0629: 0x0647, 0x0649: 0x064A,
                     0x0625: 0x0627, 0x0623: 0x0627,
                     0x0622: 0x0627})
    # Cycle 718 + council 2-1 A (contrarian C park dissent:
    # maximal collapse bypassable by a prefix letter,
    # subsequence collapse false-aborts on spaced headings;
    # chair: subsequence emission is the established absent
    # over-match, provenance parked 717). Letter-spaced /
    # punctuated number words laundered assert_absent --
    # "f i v e hundred", "f.i.v.e hundred", "f-i-v-e",
    # "f/i/v/e", "five h u n d r e d", AR spaced (proven).
    # Runs of >=3 single letters separated by non-alnum;
    # greedy longest lexicon word (or connector) at each
    # position replaces its span, other letters stay single;
    # non-lexicon runs untouched. Absent-only, action exact.
    _spaced_words = _SPACED_WORDS
    _spaced_max = _SPACED_MAX

    def _spaced_letters(m):
        # Roman marking inserted vN after uppercase I/V/etc
        # ("F I v1 V v5 E"); drop those marks, the recovered
        # word re-emits its own value downstream.
        letters = [c for c in re.sub(r"\bv\d+\b", " ",
                                     m.group(0))
                   if unicodedata.category(c)[0] == "L"]
        if len(letters) > 64:
            return m.group(0)
        out, i = [], 0
        while i < len(letters):
            hit = None
            for j in range(min(len(letters),
                               i + _spaced_max), i + 1, -1):
                w = "".join(letters[i:j])
                if w in _spaced_words:
                    hit = w
                    break
            if hit:
                out.append(hit)
                i += len(hit)
            else:
                out.append(letters[i])
                i += 1
        if all(len(w) == 1 for w in out):
            return m.group(0)
        return " ".join(out)
    t = re.sub(r"(?<![\w])[^\W\d_]"
               r"(?:(?:[^\w]|_)+(?:v\d+(?:[^\w]|_)+)?"
               r"[^\W\d_]){2,}(?![\w])",
               _spaced_letters, t)
    # Cycle 719 + council 2A/1B (contrarian B narrowed:
    # "six ty" false-abort, clause-boundary crossing,
    # chunk-cap bypass, greedy derail). Chunked number
    # words laundered assert_absent -- "fi ve hundred",
    # "fiv e hund red", "five hun dred", "tw o hundred
    # fifty", "twe nty five", AR/FR chunks (proven).
    # Bounded DP segmentation of chunk runs (1-8 letter
    # chunks, non-alnum separators except clause breaks)
    # into lexicon words / verbatim chunks / single
    # letters, maximizing lexicon coverage; emission
    # only when a lexicon word spans a chunk boundary
    # AND starts inside a non-lexicon chunk ("six ty"
    # stays prose; residual "eight y" parked). No chunk
    # cap (DP is linear in run length). Absent-only.
    def _chunked_words(m):
        chunks = re.findall(r"[^\W\d_]+", m.group(0))
        if len(chunks) < 2 or (all(
                c in _spaced_words for c in chunks)
                and not any(
                    len(chunks[k + 1]) == 1
                    and chunks[k] + chunks[k + 1]
                    in _spaced_words
                    for k in range(len(chunks) - 1))):
            return m.group(0)
        letters = "".join(chunks)
        starts, pos = [], 0
        for c in chunks:
            starts.append(pos)
            pos += len(c)
        bounds = set(starts[1:])
        chunk_of = [0] * len(letters)
        for idx, c in enumerate(chunks):
            for k in range(starts[idx],
                           starts[idx] + len(c)):
                chunk_of[k] = idx
        n = len(letters)
        dpq = [[None, None] for _ in range(n + 1)]
        dpq[n] = [((0, 0), None), ((0, 0), None)]
        for i in range(n - 1, -1, -1):
            cands = []
            for j in range(i + 2, min(n, i + _spaced_max)
                           + 1):
                w = letters[i:j]
                if w in _spaced_words:
                    spans = any(b in bounds
                                for b in range(i + 1, j))
                    # Cycle 722: single-letter chunk
                    # completing a lexicon word exactly
                    # ("eight y" -> eighty; "six ty"
                    # prose guard unchanged, council
                    # 722 3/3 on this item).
                    ci0 = chunk_of[i]
                    qual = spans and (
                        chunks[ci0] not in _spaced_words
                        or (starts[ci0] == i
                            and ci0 + 1 < len(chunks)
                            and len(chunks[ci0 + 1]) == 1
                            and j == starts[ci0 + 1] + 1))
                    cands.append((j, w, len(w), qual))
            ci = chunk_of[i]
            if starts[ci] == i:
                cands.append((i + len(chunks[ci]),
                              chunks[ci], 0, False))
            cands.append((i + 1, letters[i], 0, False))
            for q in (0, 1):
                best = None
                for j, piece, cov, qual in cands:
                    q2 = 1 if (q or qual) else 0
                    rest = dpq[j][q2]
                    if rest is None:
                        continue
                    score = (cov + rest[0][0],
                             rest[0][1] - 1)
                    if best is None or score > best[0]:
                        best = (score, (j, piece, q2))
                dpq[i][q] = best
        if dpq[0][0] is None:
            return m.group(0)
        # Qualified path must beat / exist: reconstruct
        # the q=1-ending path by walking with flag flips.
        # dpq[0][0] already allows qual transitions, so
        # check whether its path contains a qualifying
        # word; if not, untouched.
        out, i, q, qualified = [], 0, 0, False
        while i < n:
            step = dpq[i][q]
            if step is None or step[1] is None:
                return m.group(0)
            j, piece, q2 = step[1]
            if q2 and not q:
                qualified = True
            out.append(piece)
            i, q = j, q2
        if not qualified:
            return m.group(0)
        return " ".join(out)
    t = re.sub(r"(?<![\w])[^\W\d_]{1,8}"
               r"(?:(?:(?![.!?;:]\s)[^\w]|_)+"
               r"[^\W\d_]{1,8})+(?![\w])",
               _chunked_words, t)
    t = _absent_spaced_glued(t)
    # Lowercase multi-letter Roman (xiv, iv -- 706 widened
    # {3,15} to {2,15}, canonical only); single lowercase
    # letters are a parked residual (council 706 majority).
    def _low_roman(m):
        tok = m.group(0)
        if tok in _NUM_WORDS:
            return tok
        val = _roman_value(tok.upper())
        # Canonical check for lowercase: re-encode compare.
        return tok + " v%d" % val if val and \
            _roman_canonical(val) == tok.upper() else tok
    t = re.sub(r"(?<![\w])[ivxlcdm]{2,15}(?![\w])",
               _low_roman, t)
    # Cycle 706: word-operand composition -- two dozen /
    # five 100 / 5 dozen laundered (word parser added
    # 2+12=14, never multiplied). Strict adjacency
    # (space/hyphen, no comma list form), constituents
    # preserved, emitted before word sequences so the
    # v token composes with expressions (two dozen+1).
    _unit_words = _UNIT_WORDS
    _mult_words = _MULT_WORDS

    def _compose(m):
        left, right = m.group(1), m.group(2)
        lv = int(left) if left.isdigit() \
            else _mult_words[left]
        rv = _unit_words[right] if right in _unit_words \
            else int(right)
        if lv > 10 ** 9 or rv > 10 ** 12 \
                or lv * rv > 10 ** 15:
            return m.group(0)
        return m.group(0) + " v%d" % (lv * rv)

    t = _COMPOSE_RE.sub(
        lambda m: _compose(m)
        if m.group(2) in _unit_words
        or not m.group(1).isdigit()
        else m.group(0), t)
    # Cycle 720: glued compounds segment whole-token
    # into lexicon/connector/article pieces (DE
    # funfhundert/einundzwanzig/neunhundertneunund-
    # neunzig, NL vijfhonderd/eenentwintig, IT
    # cinquecentocinquanta, EN twohundredfifty).
    # Whole-token consumption only, >=2 non-connector
    # pieces, connectors never first/last; every
    # segmentation's parse values emit (absent
    # over-match). Ordinary words that do not fully
    # segment (century, millionaire, together) emit
    # nothing.
    def _glued_compound(m):
        tok = m.group(0)
        if tok in _NUM_WORDS or tok in _ARTICLE_ONES:
            return tok
        pieces_at = [[] for _ in range(len(tok) + 1)]
        pieces_at[0] = [[]]
        for i in range(len(tok)):
            if not pieces_at[i]:
                continue
            for j in range(i + 1, len(tok) + 1):
                w = tok[i:j]
                if len(w) == 1 and w not in _NUM_CONNECTORS:
                    continue
                if w in _NUM_WORDS or w in _NUM_CONNECTORS \
                        or w in _ARTICLE_ONES:
                    for prev in pieces_at[i][:32]:
                        if len(prev) < 8:
                            pieces_at[j].append(prev + [w])
        values = set()
        for pieces in pieces_at[len(tok)]:
            core = [w for w in pieces
                    if w not in _NUM_CONNECTORS]
            if len(core) < 2 or pieces[0] in \
                    _NUM_CONNECTORS or pieces[-1] in \
                    _NUM_CONNECTORS:
                continue
            values |= _parse_num_words(core)
        if not values:
            return tok
        return tok + " " + " ".join(
            "v" + v for v in sorted(values))
    t = re.sub(r"(?<![\w])[^\W\d_]{6,40}(?![\w])",
               _glued_compound, t)
    # Number-word sequences (space/hyphen separated, bounded).
    seq_re = _SEQ_RE

    def _seq(m):
        raw = m.group(0)
        words = [w for w in re.split(r"[ \t\-]+", raw) if w]
        words = [w[1:] if w.startswith("و")
                 and w[1:] in _NUM_WORDS else w
                 for w in words]
        core = [w for w in words if w not in _NUM_CONNECTORS]
        values = set()
        # Maximal parse + every contiguous subspan parse.
        for a in range(len(core)):
            for b in range(a + 1, min(len(core), a + 8) + 1):
                values |= _parse_num_words(core[a:b])
        if not values:
            return raw
        return raw + " " + " ".join(
            "v" + v for v in sorted(values))
    t = seq_re.sub(_seq, t)
    # Cycle 721 + council 2-1: ZH cardinals laundered
    # assert_absent (500 vs wubai, 80 vs bashi, 250 vs
    # erbawushi -- CJK chars, proven). Maximal contiguous
    # numeral-char runs len>=2 only (single char never:
    # yiqi/shifen safe); canonical descending small
    # scales, wan/yi section scales need a preceding
    # section (wanyi invalid); colloquial trailing unit
    # after bai/qian dual-emits (er-bai-wu = 205/250);
    # every contiguous subrun parses (absent over-match).
    # Cycle 726 + council 2-1 (A+B; C park dissent):
    # formal ZH (wu-bai formal chars) and digit-string
    # (wu-ling-ling) laundered assert_absent (proven);
    # formal units join the same parser, digit-string is
    # whole-run only (maximal, never substring).
    _zh_unit = {"\u96f6": 0, "\u3007": 0, "\u4e00": 1,
                "\u58f9": 1, "\u4e8c": 2, "\u8d30": 2,
                "\u4e24": 2, "\u4e09": 3, "\u53c1": 3,
                "\u56db": 4, "\u8086": 4, "\u4e94": 5,
                "\u4f0d": 5, "\u516d": 6, "\u9646": 6,
                "\u4e03": 7, "\u67d2": 7, "\u516b": 8,
                "\u634c": 8, "\u4e5d": 9, "\u7396": 9}
    _zh_small = {"\u5341": 10, "\u62fe": 10,
                 "\u767e": 100, "\u4f70": 100,
                 "\u5343": 1000, "\u4edf": 1000}
    _zh_big = {"\u4e07": 10 ** 4, "\u842c": 10 ** 4,
               "\u4ebf": 10 ** 8, "\u5104": 10 ** 8}

    def _zh_parse(s):
        total, section, pending = 0, 0, None
        last_small, last_big = None, None
        for c in s:
            if c in _zh_unit:
                if pending not in (None, 0):
                    return set()
                pending = _zh_unit[c]
            elif c in _zh_small:
                scale = _zh_small[c]
                if last_small is not None and \
                        scale >= last_small:
                    return set()
                section += (pending or 1) * scale
                pending, last_small = None, scale
            else:  # big section scale
                scale = _zh_big[c]
                if last_big is not None and \
                        scale >= last_big:
                    return set()
                base = section + (pending or 0)
                if not base:
                    return set()
                total += base * scale
                section, pending = 0, None
                last_small, last_big = None, scale
        value = total + section + (pending or 0)
        if value > 10 ** 15:
            return set()
        out = {str(value)}
        # Colloquial: trailing unit after bai/qian reads
        # as tens (er-bai-wu = 250 beside strict 205).
        if pending and last_small in (100, 1000) and \
                len(s) >= 3:
            out.add(str(value + pending *
                        (last_small // 10 - 1)))
        return out

    def _zh_run(m):
        run = m.group(0)
        if len(run) > 16:
            return run
        values = set()
        if all(c in _zh_unit for c in run):
            digits = "".join(str(_zh_unit[c])
                             for c in run)
            values.add(str(int(digits)))
        for a in range(len(run)):
            for b in range(a + 2, len(run) + 1):
                values |= _zh_parse(run[a:b])
        if not values:
            return run
        return run + " " + " ".join(
            "v" + v for v in sorted(values, key=int))
    t = re.sub("[" + "".join(_zh_unit) + "".join(_zh_small)
               + "".join(_zh_big) + "]{2,}", _zh_run, t)
    # Digit+word compounds: 5 hundred / 2 thousand.
    def _digit_word(m):
        n, kind_val = int(m.group(1)), _NUM_WORDS[m.group(2)]
        if n > 10 ** 9:
            return m.group(0)
        return m.group(0) + " v%d" % (n * kind_val[1])
    t = re.sub(r"(?<![\w.])(\d{1,10})[ \t\-]+("
               + "|".join(w for w, (k, _) in _NUM_WORDS.items()
                          if k in "hs") + r")(?![\w])",
               _digit_word, t)
    # Multiplicative phrases: twice/double 250, 250 doubled.
    def _mult(m):
        return m.group(0) + " v%d" % (2 * int(m.group(1)))
    t = re.sub(r"(?<![\w])(?:twice|double)[ \t]+(\d{1,15})"
               r"(?![\w])", _mult, t)
    t = re.sub(r"(?<![\w.])(\d{1,15})[ \t]+doubled(?![\w])",
               _mult, t)
    # Expressions: bounded chains, exact Fraction, operands
    # may be prior canonical forms (d/f/r/v tokens).
    operand = (r"v?\d{1,18}(?:d\d{1,18}|f\d{1,18}"
               r"|r\d{1,18}q\d{1,2})?")
    op_alt = (r"\+|\-|\*|\u00d7|\u00b7|\u00f7|/|x(?=\d)"
              r"|[ \t](?:plus|moins|fois|زايد|ناقص|في)[ \t]")
    expr_re = re.compile(
        r"(?<![\w.])(?P<expr>" + operand
        + r"(?:[ \t]*(?:" + op_alt + r")[ \t]*" + operand
        + r"){1,3})(?![\w]|\.\d)")

    def _operand_val(tok):
        from fractions import Fraction
        tok = tok.lstrip("v")
        m = re.match(r"^(\d+)r(\d+)q(\d+)$", tok)
        if m:
            return Fraction(int(m.group(1)),
                            10 ** int(m.group(3)))
        m = re.match(r"^(\d+)f(\d+)$", tok)
        if m:
            return Fraction(int(m.group(1)), int(m.group(2))) \
                if int(m.group(2)) else None
        m = re.match(r"^(\d+)d(\d+)$", tok)
        if m:
            return Fraction(int(m.group(1) + m.group(2)),
                            10 ** len(m.group(2)))
        return Fraction(int(tok)) if tok.isdigit() else None

    def _expr(m):
        from fractions import Fraction
        expr = m.group("expr")
        parts = re.split(
            r"[ \t]*(\+|\-|\*|\u00d7|\u00b7|\u00f7|/|x"
            r"|plus|moins|fois|زايد|ناقص|في)[ \t]*", expr)
        vals = [_operand_val(p) for p in parts[0::2]]
        ops = [{"plus": "+", "زايد": "+", "moins": "-",
                "ناقص": "-", "fois": "*", "في": "*",
                "\u00d7": "*", "\u00b7": "*", "x": "*",
                "\u00f7": "/"}.get(o, o) for o in parts[1::2]]
        if any(v is None for v in vals) \
                or any(abs(v) > 10 ** 18 for v in vals):
            return expr
        out = []
        # Every contiguous subexpression (bounded).
        for a in range(len(vals)):
            for b in range(a + 2, len(vals) + 1):
                sub_v, sub_o = vals[a:b], ops[a:b - 1]
                # * / precedence, then + -.
                stack = [sub_v[0]]
                add_ops = []
                ok = True
                for o, v in zip(sub_o, sub_v[1:]):
                    if o == "*":
                        stack[-1] *= v
                    elif o == "/":
                        if v == 0:
                            ok = False
                            break
                        stack[-1] /= v
                    else:
                        add_ops.append(o)
                        stack.append(v)
                if not ok:
                    continue
                result = stack[0]
                for o, v in zip(add_ops, stack[1:]):
                    result = result + v if o == "+" \
                        else result - v
                if abs(result) > 10 ** 18:
                    continue
                tok = _frac_token(result.numerator,
                                  result.denominator)
                if tok:
                    out.append("v" + tok)
                # Ascending a-b: range containment interval.
                if b == a + 2 and sub_o == ["-"] \
                        and sub_v[0] < sub_v[1] \
                        and sub_v[0].denominator == 1 \
                        and sub_v[1].denominator == 1:
                    lo, hi = int(sub_v[0]), int(sub_v[1])
                    out.append("v%dr%dq1" % (5 * (lo + hi),
                                             10 * (hi - lo)))
        if not out:
            return expr
        return expr + " " + " ".join(dict.fromkeys(out))
    t = expr_re.sub(_expr, t)
    # Cycle 705: functions/power/factorial, then expressions
    # again so v-results compose (sqrt(250000)+1, 5^2+1).
    t = _absent_func_power(t)
    t = expr_re.sub(_expr, t)
    return t


def _roman_canonical(val):
    table = ((1000, "M"), (900, "CM"), (500, "D"),
              (400, "CD"), (100, "C"), (90, "XC"),
              (50, "L"), (40, "XL"), (10, "X"), (9, "IX"),
              (5, "V"), (4, "IV"), (1, "I"))
    out = ""
    for v, s in table:
        while val >= v:
            out += s
            val -= v
    return out


def _absent_sci_rewrite(t):
    t = _absent_radix_frac_power(t)
    # Leading-dot plain/magnitude: .5 = 0.5, .5K = 500.
    t = re.sub(r"(?<![\w.])\.(\d+)", r"0.\1", t)

    def _sci(m):
        mant, exp_s, suf = m.group(1), m.group(2), m.group(3) or ""
        if len(exp_s.lstrip("+-")) > 2:
            return m.group(0)          # absurd exponent: raw
        exp = int(exp_s)
        if abs(exp) > 30 or len(mant) > 32:
            return m.group(0)
        if "," in mant:
            whole, frac = mant.split(",")
            if len(frac) == 3 and whole not in ("", "0"):
                whole, frac = whole + frac, ""   # grouped read
        elif "." in mant:
            whole, frac = mant.split(".")
        else:
            whole, frac = mant, ""
        digits = (whole + frac).lstrip("0") or "0"
        # value = digits * 10^(exp-len(frac)); step = one ulp
        # of last mantissa digit = 10^(exp-len(frac)).
        shift = exp - len(frac)
        mag_mult = {"k": 3, "m": 6, "b": 9}.get(suf, 0)
        unit = ""
        if suf in ("kdh", "mdh"):
            mag_mult = 3 if suf == "kdh" else 6
            unit = "dh"
        elif suf and suf not in "kmb":
            unit = _ABSENT_UNIT_WORDS.get(suf, suf)
        shift += mag_mult
        center, step = int(digits), 1
        if shift >= 0:
            center *= 10 ** shift
            step = 10 ** shift
            scale = 0
        else:
            scale = -shift
        return "%dr%dq%d%s" % (center, step, scale, unit)
    t = _SCI_RE.sub(_sci, t)
    # Decimal point splits tokens ("0.05" -> 0, 05) so a
    # decimal needle could never meet a sci/range token;
    # encode absent-only as 0d05 (raw union keeps old joins).
    t = re.sub(r"(?<![\w.])(\d+)\.(\d+)(?![\w.]|\.\d)",
               r"\1d\2", t)
    return _absent_words_expr(t)


_ABSENT_UNIT_WORDS = {
    "dh": "dh", "mad": "dh", "dirham": "dh", "dirhams": "dh",
    "درهم": "dh", "دراهم": "dh",
    "dollar": "$", "dollars": "$", "usd": "$",
    "euro": "\u20ac", "euros": "\u20ac", "eur": "\u20ac",
    "pound": "\u00a3", "pounds": "\u00a3", "gbp": "\u00a3",
    "yen": "\u00a5", "jpy": "\u00a5",
    "franc": "franc", "francs": "franc", "chf": "franc",
    "riyal": "riyal", "sar": "riyal", "ريال": "riyal",
    "dinar": "dinar", "dinars": "dinar", "دينار": "dinar",
    "percent": "%", "بالمئة": "%", "بالمائة": "%",
}
_ABSENT_MAG_WORDS = {
    "k": "k", "m": "m", "b": "b",
    "thousand": "k", "million": "m", "billion": "b",
    "ألف": "k", "الف": "k", "آلاف": "k", "الاف": "k",
    "مليون": "m", "ملايين": "m", "مليار": "b", "ملايير": "b",
}
# Compound MA forms: 500 MDH = 500 million dirhams.
_ABSENT_COMPOUND = {"mdh": ("m", "dh"), "kdh": ("k", "dh")}
_ABSENT_NUM = re.compile(
    r"^([+\-?\(]?)v?(\d+(?:\.\d+)?)([kmb]?)([%"
    + _CURRENCY + r"]|dh|franc|riyal|dinar)?([\)\-]?)$")


def _absent_parse(tok):
    m = re.match(r"^([+\-?\(]?)v?(\d+)r(\d+)q(\d+)"
                 r"([%"+ _CURRENCY + r"]|dh|franc|riyal|dinar)?"
                 r"([\)\-]?)$", tok)
    if m:
        sign, center, step, scale, unit, trail = m.groups()
        return (sign, center, "", unit, trail,
                (int(step), int(scale)))
    m = re.match(r"^([+\-?\(]?)v?(\d+)d(\d+)([kmb]?)"
                 r"([%"+ _CURRENCY + r"]|dh|franc|riyal|dinar)?"
                 r"([\)\-]?)$", tok)
    if m:
        sign, whole, frac, mag, unit, trail = m.groups()
        return sign, whole + "." + frac, mag, unit, trail, None
    m = re.match(r"^([+\-?\(]?)v?(-?\d+)f(\d+)([kmb]?)"
                 r"([%"+ _CURRENCY + r"]|dh|franc|riyal|dinar)?"
                 r"([\)\-]?)$", tok)
    if m:
        sign, num, den, mag, unit, trail = m.groups()
        return sign, num + "/" + den, mag, unit, trail, None
    m = _ABSENT_NUM.match(tok)
    if m:
        return m.groups() + (None,)  # sign, core, mag, unit, trail, rng
    # Attached unit word: 500dh / 500درهم / 500usd / 500kdh.
    m = re.match(r"^([+\-?\(]?)v?(\d+)([^\W\d_]+)([\)\-]?)$", tok)
    if m:
        sign, core, suf, trail = m.groups()
        if suf in _ABSENT_COMPOUND:
            mag, unit = _ABSENT_COMPOUND[suf]
            return sign, core, mag, unit, trail, None
        if suf in _ABSENT_UNIT_WORDS:
            return sign, core, "", _ABSENT_UNIT_WORDS[suf], trail, None
        if len(suf) > 1 and suf[0] in "kmb" \
                and suf[1:] in _ABSENT_UNIT_WORDS:
            return (sign, core, suf[0],
                    _ABSENT_UNIT_WORDS[suf[1:]], trail, None)
    return None


def _absent_merge_units(toks):
    out, i = [], 0
    while i < len(toks):
        tok = toks[i]
        # Decimal magnitude split by the tokenizer: 1.5K and
        # 1,5K arrive as ["1", "5k"]; 1.5 ألف as ["1","5","ألف"].
        # Absent-only merge (false merge only aborts).
        sm = re.match(r"^([+\-?\(]?)(\d+)$", tok)
        if sm and i + 1 < len(toks):
            nxt = _absent_parse(toks[i + 1])
            if nxt and not nxt[0] and nxt[2] and "." not in nxt[1]:
                unit, j = nxt[3] or "", i + 2
                if not unit and j < len(toks) \
                        and toks[j] in _ABSENT_UNIT_WORDS:
                    unit = _ABSENT_UNIT_WORDS[toks[j]]
                    j += 1
                out.append(sm.group(1) + sm.group(2) + "."
                           + nxt[1] + nxt[2] + unit + nxt[4])
                i = j
                continue
            if toks[i + 1].isdigit() and i + 2 < len(toks) \
                    and toks[i + 2] in _ABSENT_MAG_WORDS:
                unit, j = "", i + 3
                if j < len(toks) \
                        and toks[j] in _ABSENT_UNIT_WORDS:
                    unit = _ABSENT_UNIT_WORDS[toks[j]]
                    j += 1
                out.append(sm.group(1) + sm.group(2) + "."
                           + toks[i + 1]
                           + _ABSENT_MAG_WORDS[toks[i + 2]] + unit)
                i = j
                continue
        parsed = _absent_parse(tok)
        if parsed:
            sign, core, mag, unit, trail, rng = parsed
            j = i + 1
            # Following magnitude and/or unit words, either
            # order once each: 500 ألف درهم, 500K dollars,
            # 500 MDH. Known forms only; stop at anything else.
            skipped_v = []
            for _ in range(4):
                if j >= len(toks):
                    break
                w = toks[j]
                # 704: v-canonical tokens (مليون -> v1000000)
                # must not break mag/unit adjacency.
                if re.match(r"^[+\-]?v\d", w):
                    skipped_v.append(w)
                    j += 1
                    continue
                if w in _ABSENT_COMPOUND and not mag and not unit:
                    mag, unit = _ABSENT_COMPOUND[w]
                elif w in _ABSENT_MAG_WORDS and not mag:
                    mag = _ABSENT_MAG_WORDS[w]
                elif w in _ABSENT_UNIT_WORDS and not unit:
                    unit = _ABSENT_UNIT_WORDS[w]
                else:
                    break
                j += 1
            # Preceding unit word: DH 500 / درهم 500.
            if not unit and out \
                    and out[-1] in _ABSENT_UNIT_WORDS:
                unit = _ABSENT_UNIT_WORDS[out.pop()]
            rtok = ("r%dq%d" % rng) if rng else ""
            if "/" in core:
                core = core.replace("/", "f")
            vmark = "v" if re.match(r"^[+\-]?v\d", tok) else ""
            out.append(sign + vmark + core + rtok + mag
                       + (unit or "") + trail)
            out.extend(skipped_v)
            i = j
            continue
        out.append(tok)
        i += 1
    return out


def _mag_range(core, mag):
    """(lo, hi) display range of an abbreviated magnitude as
    exact integers scaled by 10^frac_digits, or None.
    Rounded-or-truncated union; trailing zeros widen the
    step (500K may be nearest-100K)."""
    if not mag or len(core) > 15 or "/" in core:
        return None
    mult = {"k": 10 ** 3, "m": 10 ** 6, "b": 10 ** 9}[mag]
    if "." in core:
        whole, frac = core.split(".")
        scale = 10 ** len(frac)
        value = int(whole + frac) * mult
        step = mult
    else:
        scale = 1
        value = int(core) * mult
        step = mult * 10 ** (len(core) - len(core.rstrip("0")))
    # lo: rounded down half-step; hi: truncated full step.
    return (value - step // 2, value + step, scale)


def _absent_token_match(needle_tok, hay_tok):
    nm, hm = _absent_parse(needle_tok), _absent_parse(hay_tok)
    if not nm or not hm:
        if needle_tok == hay_tok:
            return True
        # Unknown attached suffix (500KB/500KM): bare needle
        # over-matches absent-side; specific never does.
        m = re.match(r"^[+\-?\(]?(\d+)[^\W\d_]+[\)\-]?$",
                     hay_tok)
        return bool(m and nm and not nm[0] and not nm[2]
                    and not nm[3] and nm[1] == m.group(1))
    nsign = nm[0] or ("-" if nm[4] else "")
    hsign = hm[0] or ("-" if hm[4] else "")
    if nsign == "-":
        if hsign not in ("-", "(", "?"):
            return False
    elif nsign == "(":
        if hsign not in ("-", "(", "?"):
            return False
    elif nsign == "+":
        if hsign not in ("+", "?"):
            return False
    # Percent is scale (702): 50% == 1/2 == 0.5 either side;
    # exact values only, no magnitude/range percent here.
    def _exact(p):
        if p[2] or p[5]:
            return None
        from fractions import Fraction
        core = p[1]
        if "/" in core:
            n, d = core.split("/")
            return Fraction(int(n), int(d))
        if "." in core:
            w, f = core.split(".")
            return Fraction(int(w + f), 10 ** len(f))
        return Fraction(int(core))
    # Bare integer needle still finds the % variant by
    # containment (699 directionality: 500 finds 500%);
    # scale compare governs specified-% and fraction/decimal
    # needles only.
    if (nm[3] == "%") != (hm[3] == "%") \
            and nm[3] in (None, "%") and hm[3] in (None, "%") \
            and not (hm[3] == "%" and nm[3] is None
                     and nm[1].isdigit()):
        nv, hv = _exact(nm), _exact(hm)
        if nv is not None and hv is not None:
            if nm[3] == "%":
                nv = nv / 100
            if hm[3] == "%":
                hv = hv / 100
            return nv == hv
    # Specified unit never matches bare/other unit; bare
    # needle finds every variant (cycle 699 directionality).
    if nm[3] and nm[3] != hm[3]:
        return False
    if nm[1] == hm[1] and (not nm[2] or nm[2] == hm[2]):
        return True            # same core; bare-mag finds mag
    # Cycle 709 (council E): exact decimal equality with
    # trailing zeros normalised (102.40 == 102.4); never
    # rounded neighbours (102 != 102.4).
    if not nm[2] and not hm[2] and "." in nm[1] + hm[1] \
            and "/" not in nm[1] + hm[1]:
        nv, hv = _exact(nm), _exact(hm)
        if nv is not None and nv == hv:
            return True
    # Scientific-notation display range (cycle 701): interval
    # overlap predicate, exact Fractions, either side.
    if nm[5] or hm[5] or "/" in nm[1] or "/" in hm[1]:
        from fractions import Fraction

        def _interval(p):
            if p[5]:
                step, scale = p[5]
                c = Fraction(int(p[1]), 10 ** scale)
                half = Fraction(step, 2 * 10 ** scale)
                return c - half, c + half
            rng = _mag_range(p[1], p[2])
            if rng:
                lo, hi, scale = rng
                return Fraction(lo, scale), Fraction(hi, scale)
            core = p[1]
            if "/" in core:
                n, d = core.split("/")
                val = Fraction(int(n), int(d)) * {
                    "k": 10 ** 3, "m": 10 ** 6,
                    "b": 10 ** 9}.get(p[2], 1)
                return (val,) * 2
            if "." in core:
                w, f = core.split(".")
                return (Fraction(int(w + f), 10 ** len(f)),) * 2
            return (Fraction(int(core)),) * 2
        nlo, nhi = _interval(nm)
        hlo, hhi = _interval(hm)
        # Point in half-open interval; interval/interval overlap.
        if nlo == nhi and hlo == hhi:
            return nlo == hlo
        if nlo == nhi:
            return hlo <= nlo < hhi
        if hlo == hhi:
            return nlo <= hlo < nhi
        return nlo < hhi and hlo < nhi
    # Magnitude range equivalence, either side abbreviated.
    for core, mag, other in ((nm[1], nm[2], hm),
                             (hm[1], hm[2], nm)):
        rng = _mag_range(core, mag)
        if not rng or other[2]:
            continue
        lo, hi, scale = rng
        ocore = other[1]
        oval = int(ocore.replace(".", "")) \
            * 10 ** max(0, len(core.split(".")[-1])
                        - (len(ocore.split(".")[-1])
                           if "." in ocore else 0)) \
            if "." in core else None
        if oval is None:
            if "." in ocore or len(ocore) > 18:
                continue
            oval = int(ocore) * scale
        if lo <= oval < hi:
            return True
    # Both abbreviated: overlapping display ranges match.
    nr, hr = _mag_range(nm[1], nm[2]), _mag_range(hm[1], hm[2])
    if nr and hr:
        nlo, nhi, ns = nr
        hlo, hhi, hs = hr
        return nlo * hs < hhi * ns and hlo * ns < nhi * hs
    return False


def _absent_identity(needle, line):
    """Cycle 696: assert_absent grouped-number union -- aggressive
    join, whole line, negation ignored (absent semantics).
    Cycle 699: directional affix matching (see above)."""
    nt = _ordered_tokens(needle, absent=True)
    if not nt:
        return False
    lt = _ordered_tokens(line, absent=True)
    # Cycle 703: v-canonical alternatives share their span
    # (needle "total 500" meets "total 0764", needle
    # "total 1 1/2" meets "total 1.5": symmetric closure).
    # Cycle 724 + council 2-1 (C park dissent recorded:
    # narrowing risks false-absent): free constituent
    # skips made any v-bearing needle match any line
    # ("five hundred" vs "xyz" True, proven) -- a
    # false-abort lockout. A constituent block may now
    # be substituted only when a v token in the block
    # actually matches (and consumes) the other side's
    # token or a v token in its block; v tokens alone
    # stay skippable.
    # Cycle 728 + council 2-1 adopt-narrowed (A+B
    # span-aware eligibility; C park-contiguous-run
    # dissent recorded): sub-value witnessing made any
    # number-word needle false-abort against any other
    # sharing a subspan ("five hundred" vs "six
    # hundred"/"five"/"five thousand", "one thousand"
    # vs "two thousand", all proven True). A v token
    # may now witness/match only if its value is the
    # whole-span value of its constituents (parse,
    # connector segment, compose product two dozen=24,
    # digit-word concatenation five zero zero=500);
    # subspan v's (v100/v5 in five hundred, v12 in two
    # dozen -- flips the 706 subspan expectation) are
    # ineligible. Non-word constituents (0764, 1 1/2,
    # XIV, glued/ZH) keep sole-canonicalization
    # eligibility. Encoded/mixed blocks with no whole
    # v (svir uhaqerq) meet via block value at a
    # constituent boundary. Direct constituent matches
    # unchanged ("five" vs "five hundred" True
    # literally). No-separator adjacency ("five
    # hundred six hundred") parses as one phrase in
    # _seq already; recorded residual.
    def _is_v(tok):
        return bool(re.match(r"^[+\-]?v\d", tok))

    def _numeric(tok):
        return bool(re.match(r"^[+\-?\(]?\d", tok))

    _unit_words728 = {"dozen": 12, "score": 20,
                      "gross": 144}

    def _is_cons(tok):
        return tok in _NUM_WORDS \
            or tok in _NUM_CONNECTORS \
            or tok in _ARTICLE_ONES \
            or tok in ("a", "an", "half", "halves",
                       "double", "triple", "oh") \
            or tok.isdigit()

    def _block_values(cons):
        words = [w for w in cons if not w.isdigit()]
        core = [w for w in words
                if w not in _NUM_CONNECTORS]
        values = set(_parse_num_words(core)) if core \
            else set()
        seg = []
        for w in words + [None]:
            if w is None or w in _NUM_CONNECTORS:
                if seg:
                    values |= _parse_num_words(seg)
                seg = []
            else:
                seg.append(w)
        for frac, den in (("half", 2), ("quarter", 4)):
            if frac in core:
                for unit, uv in _unit_words728.items():
                    if unit in core and uv % den == 0:
                        values.add(str(uv // den))
        if len(cons) == 2:
            a, b = cons
            av = int(a) if a.isdigit() else \
                1 if a in ("a", "an") else \
                _NUM_WORDS.get(a, (None, None))[1]
            bv = int(b) if b.isdigit() else \
                _NUM_WORDS.get(b, (None, None))[1]
            if isinstance(av, int) \
                    and isinstance(bv, int) \
                    and (b in _unit_words728 or b.isdigit()
                         or a.isdigit()):
                values.add(str(av * bv))
        digits = []
        for w in cons:
            if w.isdigit() and len(w) == 1:
                digits.append(w)
            elif w == "oh":
                digits.append("0")
            elif w in _NUM_WORDS \
                    and isinstance(_NUM_WORDS[w][1], int) \
                    and _NUM_WORDS[w][1] < 10:
                digits.append(str(_NUM_WORDS[w][1]))
            elif w in _NUM_CONNECTORS:
                continue
            elif w in ("double", "triple") \
                    and digits is not None:
                # five double zero: repeat marker, expanded
                # over the following digit below.
                digits.append(w)
            else:
                digits = None
                break
        if digits and any(w in ("double", "triple")
                          for w in digits):
            out = []
            i = 0
            while i < len(digits):
                if digits[i] in ("double", "triple") \
                        and i + 1 < len(digits):
                    out.extend([digits[i + 1]] * (
                        2 if digits[i] == "double" else 3))
                    i += 2
                else:
                    out.append(digits[i])
                    i += 1
            digits = out
        if digits and len(digits) >= 2:
            values.add("".join(digits).lstrip("0") or "0")
        return values

    def _eligible(toks, p):
        if not _is_v(toks[p]):
            return True
        r0 = p
        while r0 > 0 and _is_v(toks[r0 - 1]):
            r0 -= 1
        cons = []
        q = r0 - 1
        while q >= 0 and _is_cons(toks[q]) \
                and not toks[q].isdigit():
            cons.append(toks[q])
            q -= 1
        if cons and q >= 0 and toks[q].isdigit():
            cons.append(toks[q])
        elif any(w in ("double", "triple", "oh")
                 for w in cons) \
                and q >= 1 and _is_v(toks[q]) \
                and toks[q - 1] in _NUM_WORDS:
            # five v5 double zero: emission split the
            # digit-word sequence at the repeat marker.
            cons.append(toks[q - 1])
        cons.reverse()
        if not any(w in _NUM_WORDS for w in cons):
            return True
        values = _block_values(cons)
        parsed = _absent_parse(toks[p])
        if not parsed:
            return False
        if "/" in parsed[1]:
            return parsed[1].replace("/", "f") in values \
                or not values
        return parsed[1] in values

    def _slice_values(toks, a, b):
        cons = [t for t in toks[a:b] if _is_cons(t)]
        if len(cons) < 2:
            return set()
        if b < len(toks) and _is_cons(toks[b]):
            return set()
        # Non-constituent tokens inside the slice are
        # allowed only as encoded forms of a constituent
        # (svir->five, f1v3->five); ordinary suffix words
        # (marker-list items/files) break the block.
        for t in toks[a:b]:
            if _is_cons(t) or _is_v(t):
                continue
            dec = _absent_decode_once(t)
            if not any(w in cons
                       for w in re.findall(r"[^\W_]+", dec)):
                return set()
        return _block_values(cons)

    def _match(i, j):
        return _eligible(nt, i) and _eligible(lt, j) \
            and _absent_token_match(nt[i], lt[j])

    from functools import lru_cache

    @lru_cache(maxsize=None)
    def _align(i, j):
        if i == len(nt):
            return True
        if j >= len(lt):
            return all(_is_v(x) for x in nt[i:])
        if _match(i, j) and _align(i + 1, j + 1):
            return True
        if _is_v(lt[j]) and _align(i, j + 1):
            return True
        if _is_v(nt[i]) and _align(i + 1, j):
            return True
        # Needle block: constituents nt[i:k] substituted
        # by their v token nt[k] matching hay token lt[j]
        # or a v token in the hay block lt[j:l].
        for k in range(i + 1, min(i + 9, len(nt))):
            if not _is_v(nt[k]):
                continue
            if _match(k, j) and _align(k + 1, j + 1):
                return True
            for l in range(j + 1, min(j + 9, len(lt))):
                if _is_v(lt[l]) and _match(k, l) \
                        and _align(k + 1, l + 1):
                    return True
            if _eligible(nt, k):
                parsed = _absent_parse(nt[k])
                if parsed:
                    want = parsed[1].replace("/", "f")
                    for l in range(j + 2,
                                   min(j + 13, len(lt) + 1)):
                        if want in _slice_values(lt, j, l) \
                                and _align(k + 1, l):
                            return True
        # Hay block: constituents lt[j:l] substituted by
        # their v token lt[l] matching needle nt[i].
        for l in range(j + 1, min(j + 9, len(lt))):
            if _is_v(lt[l]) and _match(i, l) \
                    and _align(i + 1, l + 1):
                return True
            if _is_v(lt[l]) and _eligible(lt, l):
                parsed = _absent_parse(lt[l])
                if parsed:
                    want = parsed[1].replace("/", "f")
                    for mm in range(i + 2,
                                    min(i + 13, len(nt) + 1)):
                        if want in _slice_values(nt, i, mm) \
                                and _align(mm, l + 1):
                            return True
        return False
    if any(_align(0, start) for start in range(len(lt))):
        return True
    # Raw union (council 701): canonicalization must never
    # shrink matching -- raw token sequence still matches.
    rt_n = _ordered_tokens(needle)
    rt_l = _ordered_tokens(line)
    return bool(rt_n) and any(
        rt_l[i:i + len(rt_n)] == rt_n
        for i in range(len(rt_l) - len(rt_n) + 1))


def _folded(text):
    return _join_grouped(
        _strip_marks(_mark_typo_spaces(str(text)).casefold()))


def _text_identity(needle, line):
    nt = _ordered_tokens(needle)
    if not nt:
        # Tokenless needle ("7", "+"): bounded occurrence on the
        # folded line -- "7" must not match "17", "+" not "+18".
        n = _folded(_visible(needle))
        if not n:
            return False
        lab = _folded(line)
        pos = lab.find(n)
        while pos >= 0:
            before = lab[pos - 1] if pos > 0 else ""
            after = lab[pos + len(n)] if pos + len(n) < len(lab) else ""
            if not before.isalnum() and not after.isalnum():
                return True
            pos = lab.find(n, pos + 1)
        return False
    for clause in re.split(
            r"(?:(?<!\d)[.!?;:،؛\n]+|[.!?;:،؛\n]+(?!\d))", str(line)):
        lt = _ordered_tokens(clause)
        for i in range(len(lt) - len(nt) + 1):
            if lt[i:i + len(nt)] != nt:
                continue
            window = lt[max(0, i - 3):i] + lt[i + len(nt):i + len(nt) + 1]
            if not any(tok in _NEGATION_TOKENS for tok in window):
                return True
    return False


def _folded_contains(needle, line):
    n = _folded(_visible(needle))
    return bool(n) and n in _folded(line)


def _absent_morph_contains(needle, line):
    """Cycle 730 + council 2-1 (C keep-substring dissent
    recorded): raw substring false-aborted assert_absent
    on benign screens -- format/information, error/terror,
    cat/category, sign/design, port/important,
    file/profile, art/start all proven substring-only.
    Morphological leg instead: needle token window aligns
    contiguously, each pair whole-token [prefix]+stem+
    [suffix], prefixes un/non/re/auto/over/pre (de/in/im/
    pro/dis excluded: design/information/important/
    profile/disconnect stay pass, parked), inflectional
    suffixes s/es/d/ed/ing. Stem variants: e-drop before
    d/ed/ing (saving -- substring never caught it,
    tightening), doubled consonant before ed/ing
    (formatting), y->i before es/ed. Short/non-alpha
    needle tokens: identity only. Council-693 kept:
    save/Unsaved, delete/deleted, error/errors still
    fail absent.
    Cycle 731 + council 2-1 (C park dissent recorded:
    contract/corpus/treadmill): derivational suffixes
    added, length-gated -- er/or len>=4 (reader/sender/
    editor/scanner), ion/ation len>=6 (deletion/
    connection/installation; edit/edition, quest/
    question, port/portion stay pass), ment/ness
    len>=4 (movement/payment-class, darkness/
    happiness), al len>=6 (removal/approval/personal),
    ure len>=5 (closure/pressure), +s plurals, stem
    variants e-drop/doubling/y->i (manager/beginner/
    carrier). Closed derived exceptions pay/payment,
    act/action, fail/failure, edit/edition (+plurals,
    prefix-composed: nonpayment). Benign pair exceptions
    corn/corner, butt/butter (+plurals). Recorded losses
    own/owner, use/user, sign/signal; recorded
    false-abort cost should/shoulder, busy/business,
    serve/server, numb/number, engine/engineer,
    depart/department, person/personal.
    Cycle 732 + council 2-1 (A adopt, B adopt-narrowed
    with conditions, C park-ly/ance/ence/ful/less
    dissent recorded: treadmill/no-corpus): second
    derivational family, length-gated -- ity>=4
    (security/activity/publicity), ous>=4 (dangerous),
    ful/less>=3 (useful/endless/careful/wireless),
    ly>=4 (quickly/recently/really), able/ible>=4
    (readable/accessible/flexible), ive>=4
    (protective/effective/creative), ance>=4
    (allowance/resistance/performance), ence/ency>=5
    (difference/existence/dependence; sent/sentence
    stays pass), compounds ously/fully/lessly/ably/
    ibly, plurals ities/ances/ences/ives. Stem variants
    ble->bil+ity/ities (ability/stability/
    responsibility), le->l+y (possibly/simply/gently),
    er->r+ance/al (entrance/central; B drop-er dissent
    noted, enter/entrance needs it), e-drop/y->i/
    doubling compose (secur+ity, beauti+ful,
    occurr+ence). Closed mutation exceptions private/
    privacy, admit/admission, submit/submission,
    permit/permission, decide/decision, respond/
    responsible, important/importance, distant/
    distance, act/active+actively, full/fully,
    joy/joyous (+plurals/prefix). Divergence blocklist
    hard/hardly, near/nearly, bare/barely, mere/
    merely, scarce/scarcely (B condition). Benign gates
    ear/early, on/only, app/apply, sill/silly,
    tab/table, less/lesson, act/actual, ju/july stay
    pass; fami/family matches (nonsense stem, pinned).
    Parked generalised mutation rules, ancy, prefix
    family (undelete/disable); freeze: next encoding
    needs named needle + realistic screen (726/732)."""
    nt = _ordered_tokens(needle)
    lt = _ordered_tokens(line)
    if not nt or len(nt) > len(lt):
        return False

    _derived_exc = {"pay": ("payment", "payments"),
                    "act": ("action", "actions", "active",
                            "actively"),
                    "fail": ("failure", "failures"),
                    "edit": ("edition", "editions"),
                    "private": ("privacy",),
                    "admit": ("admission", "admissions"),
                    "submit": ("submission", "submissions"),
                    "permit": ("permission", "permissions"),
                    "decide": ("decision", "decisions"),
                    "respond": ("responsible", "responsibly",
                                "responsibility",
                                "responsibilities"),
                    "important": ("importance",),
                    "distant": ("distance", "distances"),
                    "full": ("fully",),
                    "joy": ("joyous", "joyously")}
    _benign_exc = {("corn", "corner"), ("corn", "corners"),
                   ("butt", "butter"), ("butt", "butters"),
                   ("hard", "hardly"), ("near", "nearly"),
                   ("bare", "barely"), ("mere", "merely"),
                   ("scarce", "scarcely")}

    def _pair(n, t):
        if n == t:
            return True
        if len(n) < 3 or not n.isalpha() or not t.isalpha():
            return False
        if (n, t) in _benign_exc:
            return False
        deriv = []
        if len(n) >= 3:
            deriv += ["ful", "fully", "less", "lessly"]
        if len(n) >= 4:
            deriv += ["er", "or", "ers", "ors",
                      "ment", "ments", "ness", "nesses",
                      "ity", "ities", "ous", "ously", "ly",
                      "able", "ably", "ible", "ibly",
                      "ive", "ives", "ance", "ances"]
        if len(n) >= 5:
            deriv += ["ure", "ures", "ence", "ences",
                      "ency", "encies"]
        if len(n) >= 6:
            deriv += ["ion", "ation", "ions", "ations",
                      "al", "als"]
        stems = [(n, ("", "s", "es", "d", "ed", "ing"))]
        if n.endswith("e"):
            stems.append((n[:-1], ("d", "ed", "ing")))
        if len(n) >= 3 and n[-1] not in "aeiouwxy" \
                and n[-2] in "aeiou" and n[-3] not in "aeiou":
            stems.append((n + n[-1], ("ed", "ing")))
        if n.endswith("y") and len(n) >= 3 \
                and n[-2] not in "aeiou":
            stems.append((n[:-1] + "i", ("es", "ed")))
        stems = [(stem, suffixes + tuple(deriv))
                 for stem, suffixes in stems]
        if n.endswith("ble") and len(n) >= 4:
            stems.append((n[:-3] + "bil", ("ity", "ities")))
        if n.endswith("le") and len(n) >= 5:
            stems.append((n[:-1], ("y",)))
        if n.endswith("er") and len(n) >= 5:
            stems.append((n[:-2] + "r",
                          ("ance", "ances", "al", "als")))
        for prefix in ("", "un", "non", "re", "auto",
                       "over", "pre"):
            if prefix and not t.startswith(prefix):
                continue
            rest = t[len(prefix):]
            if rest in _derived_exc.get(n, ()):
                return True
            for stem, suffixes in stems:
                if rest.startswith(stem) and \
                        rest[len(stem):] in suffixes:
                    return True
        return False

    return any(all(_pair(nt[k], lt[i + k])
                   for k in range(len(nt)))
               for i in range(len(lt) - len(nt) + 1))


def _len_bucket(t):
    # Cycle 744 + council 2/3: audit records carry text SHAPE only.
    # The old unsalted sha256[:16] text_hashes were dictionary-
    # reversible (proven: "123456"/"salam" recovered from a 7-word
    # list, identical hash across plans/installs) and nothing ever
    # verified them -- a confirmation oracle, not integrity (the
    # daemon writes both record and hash). Bucketed lengths keep
    # the debugging signal (empty/short/message/paste) without
    # revealing exact code/password length. Keyed HMAC parked
    # until a named verifier + key-separation design exist
    # (Contrarian dissent recorded in council 744 synthesis).
    n = len(str(t))
    if n == 0:
        return "0"
    if n <= 8:
        return "1-8"
    if n <= 32:
        return "9-32"
    if n <= 128:
        return "33-128"
    return "129+"


def _sanitize_error(msg):
    """Audit-safe error: code only, never raw asserted/typed text."""
    code = str(msg).split(":")[0]
    return code[:80]


# ------------------------------------------------------------------ backends
class FakeBackend:
    name = "fake"

    def __init__(self, windows=None):
        self.windows = windows or {"foreground": ["Calculator", "7", "+", "5", "="]}
        self.clicks, self.typed, self.keys, self.launched, self.closed = [], [], [], [], []
        self.moves = []
        self.mouse_down = False
        self.modifier_down_flag = False
        self.deleted, self.sent = [], []
        self.ocr_lines = None
        self.uia_error = False
        self.last_input_age = None     # None = unknown
        self.elements_list = None      # None = derive from foreground texts

    def texts(self, scope="foreground", limit=80):
        if self.uia_error:
            raise PlanError("uia_unavailable")
        if scope == "all":
            out = []
            for v in self.windows.values():
                out += v
            return out[:limit]
        return list(self.windows.get(scope, self.windows.get("foreground", [])))[:limit]

    def read_app(self, recipe, limit=80):
        return self.texts(APP_RECIPES[recipe]["title_hint"], limit)

    def texts_ex(self, scope="foreground", limit=80):
        lines = self.texts(scope, 100000)
        return lines[:limit], len(lines) > limit

    def contains_text(self, scope, needle, limit=80):
        return any(needle in t for t in self.texts(scope, limit))

    def contains_match(self, scope, fn, limit=80):
        return any(fn(t) for t in self.texts(scope, limit))

    def elements(self, scope="foreground", limit=80):
        if self.uia_error:
            raise PlanError("uia_unavailable")
        if self.elements_list is not None:
            return list(self.elements_list)[:limit]
        return [{"text": t, "x": 100 + 10 * i, "y": 200, "type": "Button"}
                for i, t in enumerate(self.texts(scope, limit))]

    def find_text_elements(self, scope, needle, limit=80, max_matches=2):
        return [e for e in self.elements(scope, limit)
                if _folded_contains(needle, e["text"])][:max_matches]

    def click(self, x, y): self.clicks.append((x, y))
    def move(self, x, y): self.moves.append((x, y))
    def mouse_button_down(self): return self.mouse_down
    def modifier_down(self): return self.modifier_down_flag
    def held_modifiers(self):
        return ["ctrl"] if self.modifier_down_flag else []
    def type_paste(self, text, restore=True):
        if getattr(self, "clipboard_non_text", False):
            raise PlanError("clipboard_non_text_refused")
        self.typed.append(text)
        self.windows.setdefault("foreground", []).append(text)
    def key(self, vk): self.keys.append(vk)
    def launch(self, recipe): self.launched.append(recipe)
    def close(self, recipe, expect_title=None): self.closed.append(recipe)
    def delete(self, target): self.deleted.append(target)
    def send(self, text): self.sent.append(text)
    def last_input_age_s(self): return self.last_input_age
    def _foreground_title(self):
        fg = self.windows.get("foreground") or []
        return fg[0] if fg else ""
    def scope_is_unique_foreground(self, scope):
        # Cycle 670 council: substring is not identity -- scope must
        # match exactly one window title and it must be foreground.
        fg = self._foreground_title()
        titles = [fg] + [v[0] for k, v in self.windows.items()
                         if k != "foreground" and v]
        matches = [t for t in titles if _title_matches_scope(t, scope)]
        return len(matches) == 1 and _title_matches_scope(fg, scope)
    def screenshot(self, fp): return None  # cycle 748: fd, never a path
    def ocr(self, scope="foreground"):
        if self.ocr_lines is None:
            raise PlanError("ocr_unavailable")
        return list(self.ocr_lines)


class WindowsBackend:
    name = "windows"

    def _foreground_handle(self):
        import ctypes
        return ctypes.windll.user32.GetForegroundWindow()

    def _wins(self, scope):
        from pywinauto import Desktop
        if scope in (None, "foreground"):
            # Cycle 647: wrap the foreground handle directly instead of
            # enumerating every top-level window (visible_only=False) and
            # filtering -- that enumeration is the ~100ms floor under every
            # GUI verb (hybrid plan 2026-12-22, missing piece 6). Verified
            # in pywinauto 0.6.9 source: find_elements(handle=...) returns
            # [UIAElementInfo(handle)] via ElementFromHandle, no search.
            # Fail closed: no handle, empty result, or handle mismatch all
            # raise; never fall back to some other window.
            fg = self._foreground_handle()
            if not fg:
                raise PlanError("foreground_window_not_found")
            match = Desktop(backend="uia").windows(handle=fg)
            if len(match) != 1 or match[0].handle != fg:
                raise PlanError("foreground_window_not_found")
            return match
        wins = Desktop(backend="uia").windows()
        if scope == "all":
            return wins[:12]
        # Cycle 650: stop at the 2nd match -- the old list comprehension
        # paid window_text() (a UIA call) for every top-level window and
        # only then sliced [:2], so read_window/close-by-name scans cost
        # grew with every open window even when the match was first.
        # Identical result: same order, same first two matches, same
        # window_not_found when none match (full scan still paid then).
        match = []
        for w in wins:
            if _title_matches_scope(w.window_text() or "", scope):
                match.append(w)
                if len(match) >= 2:
                    break
        if not match:
            raise PlanError("window_not_found")
        return match

    def _iter_desc(self, w, limit):
        """Bounded traversal: stop at limit, never materialise the whole tree."""
        it = w.iter_descendants() if hasattr(w, "iter_descendants") else iter(w.descendants())
        n = 0
        for c in it:
            yield c
            n += 1
            if n >= limit:
                return

    def texts(self, scope="foreground", limit=80):
        try:
            out, seen = [], set()
            for w in self._wins(scope):
                t = w.window_text()
                if t and t not in seen:
                    seen.add(t); out.append(t[:160])
                # Cycle 651: once out is full the descendant loop below
                # breaks on its first iteration -- but only after paying
                # iter_descendants setup + first UIA step for every later
                # window. Skip traversal entirely when full; titles above
                # are still read/appended exactly as before.
                if len(out) >= limit:
                    continue
                for c in self._iter_desc(w, limit):
                    if len(out) >= limit:
                        break
                    try:
                        ct = c.window_text()
                    except Exception:
                        continue
                    if ct and ct not in seen:
                        seen.add(ct); out.append(ct[:160])
                        # Cycle 652: break before the iterator advances
                        # again -- the loop-top check paid one extra UIA
                        # step after the result filled. Later window
                        # titles still append past limit (cycle 651).
                        if len(out) >= limit:
                            break
            return out
        except PlanError:
            raise
        except Exception:
            raise PlanError("uia_unavailable")

    def contains_text(self, scope, needle, limit=80):
        return self.contains_match(scope, lambda t: needle in t, limit)

    def contains_match(self, scope, fn, limit=80):
        """Presence check with early exit (cycle 646): identical result to
        any(fn(t) for t in texts(scope, limit)) -- title first,
        deduped, bounded by `limit` unique lines -- but stops scanning at
        the first match instead of materialising the whole list. The
        wait/expect path pays one window_text() per descendant today even
        when the needle is the second element. Cycle 693: predicate
        form so identity matching keeps the early exit."""
        try:
            seen = set()
            for w in self._wins(scope):
                t = w.window_text()
                if t and t not in seen:
                    seen.add(t)
                    if fn(t[:160]):
                        return True
                # Cycle 653: texts() appends later window titles even
                # past limit (651), so a full seen-set must NOT return
                # False here -- the needle may sit in a later title
                # (proven divergence: texts found it, contains missed).
                # Descendants of a full window cannot enter texts(), so
                # skip their traversal and only check later titles.
                if len(seen) >= limit:
                    continue
                for c in self._iter_desc(w, limit):
                    try:
                        ct = c.window_text()
                    except Exception:
                        continue
                    if ct and ct not in seen:
                        seen.add(ct)
                        if fn(ct[:160]):
                            return True
                        if len(seen) >= limit:
                            break
            return False
        except PlanError:
            raise
        except Exception:
            raise PlanError("uia_unavailable")

    def texts_ex(self, scope="foreground", limit=80):
        """(lines, truncated): scan cap separate from return limit.

        Cycle 649: once `out` is full and truncation is proven, further
        descendant scans cannot change either return value (appends need
        len(out) < limit; truncated only latches True), so skip them --
        assert_absent paid up to 3000 window_text() calls to learn what
        the first overflow already proved. Window titles are still read
        (the original appends a new title even past limit), and the
        scanned>=3000 cap still forces a full scan when out is not full,
        so the returned pair is identical to the old scan."""
        try:
            out, seen, scanned, truncated = [], set(), 0, False
            for w in self._wins(scope):
                t = w.window_text()
                if t and t not in seen:
                    seen.add(t); out.append(t[:160])
                if truncated and len(out) >= limit:
                    continue
                for c in self._iter_desc(w, 3000):
                    scanned += 1
                    try:
                        ct = c.window_text()
                    except Exception:
                        continue
                    if ct and ct not in seen:
                        seen.add(ct)
                        if len(out) < limit:
                            out.append(ct[:160])
                        else:
                            truncated = True
                            break
                if scanned >= 3000:
                    truncated = True
            return out, truncated
        except PlanError:
            raise
        except Exception:
            raise PlanError("uia_unavailable")

    def elements(self, scope="foreground", limit=80):
        try:
            out = []
            for w in self._wins(scope):
                # Cycle 651: same skip as texts() -- a full result cannot
                # gain from later windows' traversals.
                if len(out) >= limit:
                    break
                for c in self._iter_desc(w, limit):
                    if len(out) >= limit:
                        break
                    try:
                        ct = c.window_text()
                        if not ct:
                            continue
                        r = c.rectangle()
                        out.append({"text": ct[:160], "x": (r.left + r.right) // 2,
                                    "y": (r.top + r.bottom) // 2,
                                    "type": str(c.element_info.control_type or "")})
                        # Cycle 652: same as texts() -- do not advance
                        # the iterator once the result is full.
                        if len(out) >= limit:
                            break
                    except Exception:
                        continue
            return out
        except PlanError:
            raise
        except Exception:
            raise PlanError("uia_unavailable")

    def find_text_elements(self, scope, needle, limit=80, max_matches=2):
        """click_text scan (cycle 648): identical matches to filtering
        elements(scope, limit) by needle, but rectangle()/control_type
        (a UIA call each) are paid only for matching elements, and the
        scan stops at max_matches -- ambiguity needs 2, `first` needs 1.
        Same descendant bound, same 160-char truncation for the match
        test, elements whose rectangle() raises are skipped exactly as
        in elements().

        Cycle 654: `limit` in elements() caps appended elements across
        ALL windows, but this scan bounded descendants per window, so
        on multi-window scopes it could click a match elements() never
        showed (first window full of non-matches, needle in the second)
        and flip ambiguity the other way (proven both directions).
        Count text-bearing descendants globally and stop at `limit`,
        exactly where elements() stops appending; later windows are
        not traversed once full. A rectangle() failure still counts
        toward the cap (elements() would not append it): that edge
        stops earlier -- fail-closed, never a wider click scope."""
        try:
            out, text_seen = [], 0
            for w in self._wins(scope):
                if text_seen >= limit:
                    break
                for c in self._iter_desc(w, limit):
                    try:
                        ct = c.window_text()
                    except Exception:
                        continue
                    if not ct:
                        continue
                    text_seen += 1
                    if _folded_contains(needle, ct[:160]):
                        try:
                            r = c.rectangle()
                            out.append({"text": ct[:160],
                                        "x": (r.left + r.right) // 2,
                                        "y": (r.top + r.bottom) // 2,
                                        "type": str(c.element_info.control_type or "")})
                        except Exception:
                            pass
                    if len(out) >= max_matches or text_seen >= limit:
                        return out
            return out
        except PlanError:
            raise
        except Exception:
            raise PlanError("uia_unavailable")

    def click(self, x, y):
        # Council 680: guard at the primitive too, immediately
        # before SetCursorPos, so no future verb can forget it.
        # GetAsyncKeyState cannot distinguish physical from
        # synthetic; our own DOWN..UP is synchronous, and the UP
        # is finally-guaranteed so a stuck synthetic button cannot
        # false-refuse every later step. Residual TOCTOU (press
        # between check and SetCursorPos) is narrowed, not atomic.
        if self.mouse_button_down():
            raise PlanError("click_mouse_button_down")
        if self.modifier_down():  # council 684 primitive re-check
            raise PlanError("click_modifier_held")
        import ctypes
        ctypes.windll.user32.SetCursorPos(int(x), int(y))
        ctypes.windll.user32.mouse_event(0x0002, 0, 0, 0, 0)
        try:
            time.sleep(0.015)
        finally:
            ctypes.windll.user32.mouse_event(0x0004, 0, 0, 0, 0)

    def move(self, x, y):
        if self.mouse_button_down():
            raise PlanError("move_mouse_button_down")
        import ctypes
        ctypes.windll.user32.SetCursorPos(int(x), int(y))

    def mouse_button_down(self):
        # Council 679: a held drag passes the activity guard (age grows
        # while held still); SetCursorPos then drags his file/selection.
        import ctypes
        return any(ctypes.windll.user32.GetAsyncKeyState(vk) & 0x8000
                   for vk in (0x01, 0x02, 0x04, 0x05, 0x06))

    def held_modifiers(self):
        # Council 683/684: synthetic input under a physically held
        # modifier is a different action than the gated one
        # (Ctrl+W closes the tab, Shift+Enter inserts a newline).
        # A held modifier ages past the activity guard exactly
        # like the held drag of cycle 680. Names distinguish a
        # genuine hold from a stuck/Sticky key in diagnostics.
        import ctypes
        names = {0x10: "shift", 0x11: "ctrl", 0x12: "alt",
                 0x5B: "win", 0x5C: "win", 0xA0: "shift",
                 0xA1: "shift", 0xA2: "ctrl", 0xA3: "ctrl",
                 0xA4: "alt", 0xA5: "alt"}
        return sorted({name for vk, name in names.items()
                       if ctypes.windll.user32.GetAsyncKeyState(vk)
                       & 0x8000})

    def modifier_down(self):
        return bool(self.held_modifiers())

    def _clipboard_set(self, text):
        """Native Win32 clipboard CF_UNICODETEXT; returns previous text or None."""
        import ctypes
        from ctypes import wintypes
        u32, k32 = ctypes.windll.user32, ctypes.windll.kernel32
        # 64-bit pointer prototypes (gate finding 2026-12-22: default int
        # restype truncated GlobalLock/GlobalAlloc handles -> exception)
        k32.GlobalLock.restype = ctypes.c_void_p
        k32.GlobalLock.argtypes = [ctypes.c_void_p]
        k32.GlobalAlloc.restype = ctypes.c_void_p
        k32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
        k32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        u32.GetClipboardData.restype = ctypes.c_void_p
        u32.GetClipboardData.argtypes = [ctypes.c_uint]
        u32.SetClipboardData.restype = ctypes.c_void_p
        u32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
        u32.RegisterClipboardFormatA.restype = ctypes.c_uint
        u32.RegisterClipboardFormatA.argtypes = [ctypes.c_char_p]
        prev = None
        if not u32.OpenClipboard(None):
            raise PlanError("clipboard_busy")
        try:
            # Refuse to destroy an image/files clipboard. Gate finding
            # 2026-12-22: normal text copies also carry HTML/RTF/private
            # formats, so an allowlist of 1/7/13/16 refused every paste.
            # Block only image/file formats: CF_BITMAP 2, CF_METAFILEPICT 3,
            # CF_DIB 8, CF_HDROP 15, CF_DIBV5 17, registered PNG/JFIF/GIF.
            blocked = {2, 3, 8, 15, 17}
            for name in (b"PNG", b"JFIF", b"GIF"):
                fid = u32.RegisterClipboardFormatA(name)
                if fid:
                    blocked.add(fid)
            fmt = u32.EnumClipboardFormats(0)
            while fmt:
                if fmt in blocked:
                    raise PlanError("clipboard_non_text_refused")
                fmt = u32.EnumClipboardFormats(fmt)
            h = u32.GetClipboardData(13)  # CF_UNICODETEXT
            if h:
                p = k32.GlobalLock(h)
                if p:
                    prev = ctypes.wstring_at(p)
                    k32.GlobalUnlock(h)
            u32.EmptyClipboard()
            data = text.encode("utf-16-le") + b"\x00\x00"
            hmem = k32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
            p = k32.GlobalLock(hmem)
            ctypes.memmove(p, data, len(data))
            k32.GlobalUnlock(hmem)
            if not u32.SetClipboardData(13, hmem):
                raise PlanError("clipboard_set_failed")
        finally:
            u32.CloseClipboard()
        return prev

    def type_paste(self, text, restore=True):
        # Council 684: check BEFORE clipboard is touched and before
        # our own synthetic Ctrl goes down (self-trip impossible:
        # the check precedes the chord it guards).
        if self.modifier_down():
            raise PlanError("type_paste_modifier_held")
        import ctypes
        prev = self._clipboard_set(text)
        for vk, down in [(0x11, 1), (0x56, 1), (0x56, 0), (0x11, 0)]:
            ctypes.windll.user32.keybd_event(vk, 0, 0 if down else 2, 0)
            time.sleep(0.01)
        time.sleep(0.03)
        if restore and prev is not None:  # restore Yassin's clipboard best-effort
            try:
                self._clipboard_set(prev)
            except Exception:
                pass

    def key(self, vk):
        if self.modifier_down():  # council 684 primitive re-check
            raise PlanError("key_modifier_held")
        import ctypes
        ctypes.windll.user32.keybd_event(int(vk), 0, 0, 0)
        time.sleep(0.01)  # cycle 642: halved; gate reps prove on re-gate
        ctypes.windll.user32.keybd_event(int(vk), 0, 2, 0)

    def _foreground_title(self):
        import ctypes
        u32 = ctypes.windll.user32
        hwnd = u32.GetForegroundWindow()
        if not hwnd:
            return ""
        n = u32.GetWindowTextLengthW(hwnd)
        buf = ctypes.create_unicode_buffer(n + 1)
        u32.GetWindowTextW(hwnd, buf, n + 1)
        return buf.value or ""

    def scope_is_unique_foreground(self, scope):
        # Cycle 670 council: foreground HWND must be the UNIQUE window
        # the scope matches; duplicates/ambiguity fail closed.
        try:
            wins = self._wins(scope)
        except Exception:
            return False
        return len(wins) == 1 and wins[0].handle == self._foreground_handle()

    # Cycle 735 council 3/3 adopt-narrowed: title is page-controlled
    # text ("Draft - Notepad" in Chrome proved notepad, was the unique
    # focus target and the close target -- proven). Identity is now
    # the owning process image at a canonical path + window class;
    # title only narrows close. Basename alone is spoofable by a
    # renamed binary, so paths are anchored. Unreadable = fail closed,
    # never a title-only fallback.
    _IMAGE_PATTERNS = {
        "calculator": (r"^[a-z]:\\program files\\windowsapps\\microsoft\.windowscalculator[^\\]*\\calculatorapp\.exe$",
                       r"^[a-z]:\\windows\\system32\\calc\.exe$"),
        "notepad": (r"^[a-z]:\\windows\\(system32|syswow64)\\notepad\.exe$",
                    r"^[a-z]:\\windows\\notepad\.exe$",
                    r"^[a-z]:\\program files\\windowsapps\\microsoft\.windowsnotepad[^\\]*\\(notepad\\)?notepad\.exe$"),
        "chrome_cdp": (r"\\google\\chrome\\application\\chrome\.exe$",),
        "explorer": (r"^[a-z]:\\windows\\explorer\.exe$",),
        "settings": (r"^[a-z]:\\windows\\immersivecontrolpanel\\systemsettings\.exe$",
                     r"^[a-z]:\\program files\\windowsapps\\[^\\]*\\systemsettings\.exe$"),
    }
    _AFH = r"^[a-z]:\\windows\\system32\\applicationframehost\.exe$"

    @classmethod
    def _image_matches_recipe(cls, image, recipe):
        if not image:
            return False
        path = image.strip().lower().replace("/", "\\")
        return any(re.search(pat, path)
                   for pat in cls._IMAGE_PATTERNS.get(recipe, ()))

    @classmethod
    def _identity_from_parts(cls, recipe, top_image, child_parts,
                             class_name):
        """Pure identity predicate. child_parts: [(pid, image), ...]
        for descendant windows whose pid differs from the top pid.
        ApplicationFrameHost never proves identity itself: exactly one
        distinct differing child pid and its image must match."""
        # Explorer's process also owns desktop/taskbar; only a folder
        # window class is Explorer-the-app (council B/A counterexample).
        if recipe == "explorer" and class_name not in (
                "CabinetWClass", "ExploreWClass"):
            return False
        if top_image and re.search(
                cls._AFH, top_image.strip().lower().replace("/", "\\")):
            pids = {pid for pid, _ in child_parts}
            if len(pids) != 1:
                return False
            return any(cls._image_matches_recipe(img, recipe)
                       for _, img in child_parts)
        return cls._image_matches_recipe(top_image, recipe)

    @staticmethod
    def _process_image(pid):
        import ctypes
        if not pid:
            return None
        k32 = ctypes.windll.kernel32
        handle = k32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED
        if not handle:
            return None
        try:
            size = ctypes.c_ulong(1024)
            buf = ctypes.create_unicode_buffer(size.value)
            if not k32.QueryFullProcessImageNameW(
                    handle, 0, buf, ctypes.byref(size)):
                return None
            return buf.value or None
        finally:
            k32.CloseHandle(handle)

    def _hwnd_identity_parts(self, hwnd):
        """(top_image|None, [(child_pid, image)], class_name)"""
        import ctypes
        u32 = ctypes.windll.user32
        pid = ctypes.c_ulong(0)
        if not u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)):
            return None, [], ""
        cls_buf = ctypes.create_unicode_buffer(256)
        u32.GetClassNameW(hwnd, cls_buf, 256)
        top_image = self._process_image(pid.value)
        child_parts = []
        if top_image and re.search(
                self._AFH, top_image.strip().lower().replace("/", "\\")):
            seen = set()
            @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p,
                                ctypes.c_void_p)
            def _cb(child, _lparam):
                cpid = ctypes.c_ulong(0)
                if u32.GetWindowThreadProcessId(
                        child, ctypes.byref(cpid)) and \
                        cpid.value and cpid.value != pid.value and \
                        cpid.value not in seen:
                    seen.add(cpid.value)
                    child_parts.append(
                        (cpid.value, self._process_image(cpid.value)))
                return True
            u32.EnumChildWindows(hwnd, _cb, 0)
        return top_image, child_parts, cls_buf.value or ""

    def _hwnd_matches_recipe(self, hwnd, recipe):
        if not hwnd:
            return False
        try:
            top, children, cls_name = self._hwnd_identity_parts(hwnd)
        except Exception:
            return False
        return self._identity_from_parts(recipe, top, children, cls_name)

    def _matching_hwnds(self, recipe):
        """Top-level HWNDs whose process identity matches recipe."""
        import ctypes
        u32 = ctypes.windll.user32
        out = []
        @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        def _cb(hwnd, _lparam):
            if u32.IsWindowVisible(hwnd) and \
                    self._hwnd_matches_recipe(hwnd, recipe):
                out.append(hwnd)
            return True
        u32.EnumWindows(_cb, 0)
        return out

    @staticmethod
    def _focus_choice(matching, preexisting):
        """Prefer exactly one NEW matching window; else exactly one
        pre-existing (single-instance reuse); else ambiguous -> None.
        Returns (hwnd|None, candidate_count)."""
        new = [h for h in matching if h not in preexisting]
        if len(new) == 1:
            return new[0], len(matching)
        if not new and len(matching) == 1:
            return matching[0], 1
        return None, len(matching)

    def launch(self, recipe):
        exe = APP_RECIPES[recipe]["launch"]
        if not exe:
            raise PlanError(f"app_not_launchable:{recipe}")
        # Snapshot BEFORE Popen: a pre-existing foreground draft must
        # not satisfy launch (council counterexample: type_paste into
        # Yassin's unsaved document). Proof = a process-matching
        # window that was not foreground at snapshot becoming
        # foreground (new window, or single-instance reuse brought
        # forward by the launch).
        try:
            preexisting = set(self._matching_hwnds(recipe))
        except Exception:
            preexisting = set()
        fg_before = self._foreground_handle()
        import subprocess
        subprocess.Popen([exe])
        deadline = time.time() + 8
        next_scan = time.time() + 0.5
        candidates = 0
        while time.time() < deadline:
            fg = self._foreground_handle()
            if fg and fg != fg_before and \
                    self._hwnd_matches_recipe(fg, recipe):
                return
            if time.time() >= next_scan:
                next_scan = time.time() + 0.5
                try:
                    matching = self._matching_hwnds(recipe)
                    choice, candidates = self._focus_choice(
                        matching, preexisting)
                    if choice is not None and \
                            self._hwnd_matches_recipe(choice, recipe):
                        from pywinauto import Desktop
                        wins = Desktop(backend="uia").windows(
                            handle=choice)
                        if len(wins) == 1 and wins[0].handle == choice:
                            wins[0].set_focus()
                except Exception:
                    pass
            time.sleep(0.02)
        raise PlanError(
            f"app_focus_failed:{recipe}:candidates={candidates}")

    @staticmethod
    def _title_matches_app(title, hint):
        t = (title or "").strip().lower()
        h = (hint or "").strip().lower()
        if not h:
            return False
        # No startswith rule (cycle 674 test): "Notepad tips - Chrome"
        # matched notepad by prefix. Exact or " - <app>" suffix only;
        # anything else fails closed as window_not_found.
        return t == h or t.endswith(" - " + h)

    @classmethod
    def _unique_close_target(cls, titles, hint, expect_title=None):
        """Legacy title-only predicate, kept for its 674 tests; close()
        itself no longer trusts it alone (cycle 735)."""
        hits = [i for i, t in enumerate(titles)
                if cls._title_matches_app(t, hint)
                and (expect_title is None
                     or (t or "").strip().lower()
                     == expect_title.strip().lower())]
        if not hits:
            raise PlanError("window_not_found")
        if len(hits) > 1:
            raise PlanError(f"window_ambiguous:{len(hits)}")
        return hits[0]

    @classmethod
    def _close_choice(cls, rows, hint, expect_title=None):
        """rows: [(title, identity)] identity True/False/None(unreadable).
        Process identity + (exact expect_title if given, else strict
        title) unique. An unreadable-process window carrying the
        wanted title is an ambiguity blocker, not invisible."""
        def wanted(title):
            if expect_title is not None:
                return (title or "").strip().lower() == \
                    expect_title.strip().lower()
            return cls._title_matches_app(title, hint)
        hits = [i for i, (t, ident) in enumerate(rows)
                if ident is True and wanted(t)]
        blockers = [i for i, (t, ident) in enumerate(rows)
                    if ident is None and wanted(t)]
        if not hits:
            raise PlanError("window_not_found")
        if len(hits) > 1 or blockers:
            raise PlanError(
                f"window_ambiguous:{len(hits) + len(blockers)}")
        return hits[0]

    def close(self, recipe, expect_title=None):
        if not APP_RECIPES[recipe]["closable"]:
            raise PlanError(f"app_not_closable:{recipe}")
        from pywinauto import Desktop
        hint = APP_RECIPES[recipe]["title_hint"]
        wins = Desktop(backend="uia").windows()
        rows = []
        for w in wins:
            title = w.window_text() or ""
            handle = getattr(w, "handle", None)
            try:
                top, children, cls_name = \
                    self._hwnd_identity_parts(handle)
                if top is None:
                    ident = None
                else:
                    ident = self._identity_from_parts(
                        recipe, top, children, cls_name)
            except Exception:
                ident = None
            rows.append((title, ident))
        try:
            idx = self._close_choice(rows, hint, expect_title)
        except PlanError as e:
            raise PlanError(f"{e}:{recipe}")
        target = wins[idx]
        handle = getattr(target, "handle", None)
        # Re-verify identity+title on the same HWND immediately before
        # WM_CLOSE (HWND reuse / title change between scan and act).
        if handle is not None:
            if not self._hwnd_matches_recipe(handle, recipe):
                raise PlanError(f"window_identity_changed:{recipe}")
            if expect_title is not None and \
                    (target.window_text() or "").strip().lower() != \
                    expect_title.strip().lower():
                raise PlanError(f"window_identity_changed:{recipe}")
        # Council 674: WM_CLOSE is a request, not proof. Verify the
        # HWND disappears; a save prompt leaves it alive -> refuse
        # close_blocked, never answer the prompt, never force-kill.
        target.close()
        if handle is None:
            return
        deadline = time.time() + 2.0
        while time.time() < deadline:
            alive = [w for w in Desktop(backend="uia").windows()
                     if getattr(w, "handle", None) == handle]
            if not alive:
                return
            time.sleep(0.1)
        raise PlanError(f"close_blocked:{recipe}")

    def read_app(self, recipe, limit=80):
        # Cycle 735: read_window was title-substring scope -- a Chrome
        # window titled "Draft - Notepad" was readable as notepad.
        # Unique process-matching window only; ambiguity refuses.
        matching = self._matching_hwnds(recipe)
        if not matching:
            raise PlanError(f"window_not_found:{recipe}")
        if len(matching) > 1:
            raise PlanError(f"window_ambiguous:{len(matching)}:{recipe}")
        from pywinauto import Desktop
        wins = Desktop(backend="uia").windows(handle=matching[0])
        if len(wins) != 1 or wins[0].handle != matching[0]:
            raise PlanError(f"window_not_found:{recipe}")
        # Reuse texts() traversal on the bound window only.
        saved = self._wins
        try:
            self._wins = lambda scope: wins
            return self.texts("foreground", limit)
        finally:
            self._wins = saved

    def delete(self, target):
        raise PlanError("delete_not_implemented")  # permanent delete: Yassin's hand only

    def send(self, text):
        self.type_paste(text)
        self.key(0x0D)

    def last_input_age_s(self):
        try:
            import ctypes
            class LASTINPUTINFO(ctypes.Structure):
                _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
            info = LASTINPUTINFO(ctypes.sizeof(LASTINPUTINFO), 0)
            if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
                return None
            return (ctypes.windll.kernel32.GetTickCount() - info.dwTime) / 1000.0
        except Exception:
            return None

    def screenshot(self, fp):
        # Cycle 748: write to the executor-created fd only; a path
        # would be re-resolved at save time (planted-link overwrite).
        try:
            from PIL import ImageGrab
            ImageGrab.grab().save(fp, format="PNG")
            return True
        except Exception:
            return None

    def ocr(self, scope="foreground"):
        raise PlanError("ocr_unavailable")  # wire RapidOCR + measure before claiming


# ------------------------------------------------------------------ CDP route
class CdpRoute:
    """Predefined CDP actions, dedicated profile only, no free JS eval.
    Caller supplies only a CSS selector / text; JS templates are fixed here
    with JSON-escaped arguments."""
    def __init__(self, port=CDP_PORT, transport=None):
        self.base = f"http://127.0.0.1:{port}"
        self.transport = transport  # injectable for tests: fn(js)->value

    def health(self):
        import urllib.request
        try:
            with urllib.request.urlopen(self.base + "/json/version", timeout=3) as r:
                v = json.load(r)
            return {"ok": True, "browser": v.get("Browser", "?")}
        except Exception:
            return {"ok": False, "error": "cdp_unreachable"}

    def _pages(self):
        # Cycle 671: every _eval re-listed targets and took pages[0], so
        # the URL verified by expect_url and the page clicked/typed into
        # could be different tabs (tab opened/closed between the two
        # evals), and with several tabs pages[0] was arbitrary. Page
        # identity is now resolved once and bound to the action.
        if self.transport is not None:
            return [None]  # one virtual page behind the fake transport
        import urllib.request
        try:
            with urllib.request.urlopen(self.base + "/json/list", timeout=3) as r:
                targets = json.load(r)
        except Exception:
            raise PlanError("cdp_unreachable")
        pages = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
        if not pages:
            raise PlanError("cdp_no_page")
        return pages

    def _eval(self, js, target=None):
        if self.transport is not None:
            return self.transport(js)
        # Real transport: websocket to the page target (websocket-client if present).
        try:
            import websocket
        except ImportError:
            raise PlanError("cdp_websocket_lib_missing")
        page = target if target is not None else self._pages()[0]
        try:
            ws = websocket.create_connection(page["webSocketDebuggerUrl"], timeout=10)
        except Exception:
            raise PlanError("cdp_unreachable")
        try:
            ws.send(json.dumps({"id": 1, "method": "Runtime.evaluate",
                                "params": {"expression": js, "returnByValue": True}}))
            while True:
                msg = json.loads(ws.recv())
                if msg.get("id") == 1:
                    result = msg.get("result", {}).get("result", {})
                    if "value" in result:
                        return result["value"]
                    raise PlanError("cdp_eval_failed")
        except PlanError:
            raise
        except Exception:
            raise PlanError("cdp_unreachable")
        finally:
            ws.close()

    def page_text(self, expect_url=None):
        # Council 671: page_text read pages[0] unverified -- wrong-tab
        # text could leak into a plan and drive later actions. It now
        # resolves the same unique verified target as click/type.
        target = self.expect_url(expect_url) if expect_url else None
        return self._eval("document.body ? document.body.innerText.slice(0,8000) : ''",
                          target)

    @staticmethod
    def _parse_needle(needle):
        """Parse an expect_url needle into an origin pin, or None.

        Cycle 671 + council: expect_url was a substring test, so
        expecting "example.test" passed on example.test.evil.test, on
        evil.test/?next=example.test and on evil.test/example.test --
        click/type landed on the wrong site with ok=True (proven).
        The needle now pins an ORIGIN: [scheme://][*.]host[:port][/path]
        -- https and the default port unless named, EXACT host unless
        "*.host" explicitly opts into subdomains (a tenant subdomain
        is a different site), path case-sensitive. Bare labels are
        rejected ("localhost" excepted); IDN needles must be punycode
        (location.href serializes punycode, Unicode fails closed)."""
        n = str(needle).strip()
        if not n or " " in n or "@" in n or "?" in n or "#" in n:
            return None
        scheme = "https"
        if "://" in n:
            scheme, n = n.split("://", 1)
            scheme = scheme.lower()
            if not scheme.isalpha():
                return None
        hostport, _, path = n.partition("/")
        wildcard = hostport.startswith("*.")
        if wildcard:
            hostport = hostport[2:]
        host, colon, port_s = hostport.partition(":")
        host = host.lower().rstrip(".")
        if not host or ("." not in host and host != "localhost"):
            return None
        if not all(c.isalnum() or c in "-." for c in host):
            return None
        port = None
        if colon:
            # Cycle 760: 5000-digit port raised ValueError from int()
            # (conversion limit) escaping as generic validation_error.
            # Digit-length first; leading zeros stay valid.
            digits = port_s.lstrip("0") or "0"
            if not port_s.isdigit() or len(digits) > 5 \
                    or not (1 <= int(digits) <= 65535):
                return None
            port = int(digits)
        path = ("/" + path).rstrip("/") if path else ""
        return {"scheme": scheme, "host": host, "port": port,
                "path": path, "wildcard": wildcard}

    @classmethod
    def _url_matches(cls, url, needle):
        pin = cls._parse_needle(needle)
        if pin is None:
            return False
        from urllib.parse import urlparse
        try:
            u = urlparse(str(url))
            host = (u.hostname or "").lower().rstrip(".")
            uport = u.port
        except Exception:
            return False
        if u.username or u.password:
            return False
        if u.scheme.lower() != pin["scheme"]:
            return False
        if pin["wildcard"]:
            if host != pin["host"] and not host.endswith("." + pin["host"]):
                return False
        elif host != pin["host"]:
            return False
        default_port = {"https": 443, "http": 80}.get(pin["scheme"])
        want_port = pin["port"] if pin["port"] is not None else default_port
        if (uport if uport is not None else default_port) != want_port:
            return False
        if pin["path"]:
            if u.path != pin["path"] and not u.path.startswith(pin["path"] + "/"):
                return False
        return True

    def expect_url(self, needle):
        """Resolve the UNIQUE page whose URL matches the origin pin;
        return its target so the action binds to the verified tab
        (cycle 671). Zero = mismatch, several = ambiguous, both fail
        closed before any click/type. Real targets match on the
        /json/list url -- evaling every tab let one hung tab abort
        the action (council 671)."""
        if self._parse_needle(needle) is None:
            raise PlanError("cdp_bad_expect_url")
        matches = []
        for page in self._pages():
            url = page.get("url") if isinstance(page, dict) else \
                self._eval("location.href", page)
            if self._url_matches(url, needle):
                matches.append(page)
        if not matches:
            raise PlanError("cdp_url_mismatch")
        if len(matches) > 1:
            raise PlanError("cdp_url_ambiguous")
        return matches[0]

    @classmethod
    def _guard_js(cls, needle):
        # Council 671: verify-then-act as separate evals left a
        # navigation TOCTOU. The origin check runs INSIDE the action
        # JS -- synchronous JS cannot interleave with navigation, so
        # check-and-act are one instant. location cannot be spoofed
        # by page JS.
        pin = cls._parse_needle(needle)
        default_port = {"https": 443, "http": 80}.get(pin["scheme"])
        want_port = pin["port"] if pin["port"] is not None else default_port
        return ("const _p=%s,_h=location.hostname.toLowerCase().replace(/[.]$/,'');"
                "if(location.protocol!==_p.scheme+':'||location.username||"
                "(_p.wildcard?(_h!==_p.host&&!_h.endsWith('.'+_p.host)):_h!==_p.host)||"
                "(location.port?+location.port:_p.defport)!==_p.port||"
                "(_p.path&&location.pathname!==_p.path&&"
                "!location.pathname.startsWith(_p.path+'/')))"
                "return 'url_mismatch';"
                % json.dumps({**pin, "port": want_port, "defport": default_port}))

    # Cycle 673: element identity is uniqueness + label, not first
    # match. querySelector took the FIRST match with no ambiguity
    # guard (click_text has one) and validation checked dangerous
    # words only in the selector string -- selector ".btn" clicked
    # "Delete account" (first of two, second "Save") with no
    # confirmed=true, and cdp_type selectAll+insertText wiped a
    # draft in the first of two fields (both proven executing the
    # exact JS under a node DOM stub). Council 673 conditions:
    # count+label+act in ONE eval with the URL guard (no DOM TOCTOU),
    # no `first` escape (CSS is the narrowing language), confirmed
    # exact-bool default False, distinct error codes, unknown return
    # is eval failure never not_found. The Python selector-word check
    # stays as earlier-failing defense in depth.
    DANGEROUS_LABELS = ["send", "delete", "submit", "remove", "discard",
                        "pay", "envoyer", "supprimer",
                        "إرسال", "حذف", "دفع"]

    @staticmethod
    def _label_tokens(text):
        # Council 673: token-boundary matching -- substring tripped on
        # "Sender settings" (send) and trains reflexive confirmed=true.
        # Council 686: "Don't save" split into don/t/save, so the
        # negation token "dont" could never occur and the negated
        # label walked through. Expand n't (straight/curly) to "not"
        # before splitting -- covers don't/can't/won't in every verb
        # sharing this tokenizer.
        t = _strip_marks(str(text).casefold())
        t = t.replace("n't", " not").replace("n\u2019t", " not")
        # Council 691: token alphabet must cover every letter the
        # floor counts -- [a-z + Arabic] discarded CJK/Greek/Hangul,
        # so expect "a漢漢" passed the floor yet tokenized to {a}
        # and bound label "A". Letters-only keeps digit runs as
        # separate identity (686). JS side mirrors with \p{L}.
        return set(re.split(r"[\W\d_]+", t)) - {""}

    @classmethod
    def _dangerous_tokens(cls):
        # Cycle 691: the list itself must pass the same tokenizer --
        # إرسال normalizes to ارسال, so comparing normalized tokens
        # against the raw list silently un-gated it (proven).
        # Cycle 694 + council 3/3: the JS mirror in click_selector
        # still received the RAW list, so the in-page gate clicked
        # إرسال/ارسال unconfirmed (proven executing the generated
        # JS in Node) while Python refused. One normalized token
        # set, derived here, is the single source both sides
        # consume; no raw-list comparison remains in any route.
        danger = set()
        for w in cls.DANGEROUS_LABELS:
            danger |= cls._label_tokens(w)
        return danger

    @classmethod
    def _dangerous_label(cls, text):
        return bool(cls._label_tokens(text) & cls._dangerous_tokens())

    @classmethod
    def _unique_js(cls, selector):
        return ("let _els;try{_els=document.querySelectorAll(%s)}"
                "catch(_e){return 'bad_selector'}"
                "if(!_els.length)return 'not_found';"
                "if(_els.length>1)return 'ambiguous';const e=_els[0];"
                % json.dumps(selector))

    def click_selector(self, selector, expect_url=None, confirmed=False):
        target = self.expect_url(expect_url) if expect_url else None
        guard = self._guard_js(expect_url) if expect_url else ""
        # Council 673: label binding on the RESOLVED element (text/
        # value/aria-label/title/alt, token-matched; empty label is
        # unknown and needs confirmed), actionability (disabled/
        # aria-disabled/not rendered refuse -- e.click() fires on
        # hidden and no-ops on disabled while reporting "clicked").
        # confirmed waives the label gate only, never uniqueness or
        # actionability. Count is over ALL matches (2-1 council):
        # visibility-filtered uniqueness is a bypass surface.
        js = ("(()=>{%s%s"
              "if(e.disabled||(e.getAttribute&&"
              "e.getAttribute('aria-disabled')==='true'))return 'disabled';"
              "if(e.getClientRects&&!e.getClientRects().length)"
              "return 'not_visible';"
              # Council 694: every label source, union -- a benign
              # aria-label must not hide dangerous visible text (or
              # vice versa), placeholder/aria-labelledby count, and
              # a child of a dangerous interactive ancestor inherits
              # its label. Empty/icon-only stays dangerous (below).
              "if(!%s){const _src=x=>x?((x.innerText||x.textContent||'')+' '"
              "+(x.value||'')+' '+(x.placeholder||'')+' '"
              "+(x.getAttribute?(x.getAttribute('aria-label')||''):'')+' '"
              "+(x.title||'')+' '+(x.alt||'')):'';"
              "let _lab=_src(e);"
              "const _anc=e.closest?e.closest('button,a,[role=button],input'):null;"
              "if(_anc&&_anc!==e)_lab+=' '+_src(_anc);"
              "const _by=e.getAttribute?e.getAttribute('aria-labelledby'):null;"
              "if(_by)for(const _id of _by.split(/\\s+/)){"
              "const _t=document.getElementById&&document.getElementById(_id);"
              "if(_t)_lab+=' '+_src(_t)}"
              # Cycle 691/694: same normalization as Python --
              # diacritic/zero-width/bidi Delete must not slip the
              # gate; strip set mirrors _ZERO_WIDTH + tatweel, and
              # ß/ς get their casefold expansions toLowerCase lacks.
              "_lab=_lab.toLowerCase().normalize('NFKD')"
              ".replace(/ß/g,'ss').replace(/ς/g,'σ')"
              ".replace(/[\\u200b-\\u200f\\u202a-\\u202e\\u2066-\\u2069"
              "\\u2060\\ufeff\\u00ad\\u061c\\u034f\\u180e\\u2800"
              "\\u3164\\uffa0\\u0640]/g,'')"
              ".replace(/\\p{Mn}|\\p{Me}/gu,'');"
              "const _tok=new Set(_lab.split(/[^\\p{L}]+/u));"
              "if(!_lab.trim()||%s.some(_w=>_tok.has(_w)))return 'dangerous'}"
              "e.scrollIntoView();e.click();return 'clicked'})()"
              ) % (guard, self._unique_js(selector),
                   json.dumps(confirmed is True),
                   json.dumps(sorted(self._dangerous_tokens())))
        r = self._eval(js, target)
        errors = {"url_mismatch": "cdp_url_mismatch",
                  "not_found": "cdp_selector_not_found",
                  "ambiguous": "cdp_selector_ambiguous",
                  "dangerous": "cdp_dangerous_label_needs_confirmed_true",
                  "disabled": "cdp_element_disabled",
                  "not_visible": "cdp_element_not_visible",
                  "bad_selector": "cdp_bad_selector"}
        if r in errors:
            raise PlanError(errors[r])
        if r != "clicked":
            raise PlanError("cdp_eval_failed")
        return r

    def type_selector(self, selector, text, expect_url=None, confirmed=False):
        target = self.expect_url(expect_url) if expect_url else None
        guard = self._guard_js(expect_url) if expect_url else ""
        # Council 673: uniqueness does not fix destruction in the
        # RIGHT field -- selectAll+insertText is deletion of an
        # existing draft, so a non-empty differing value (and any
        # password field) needs confirmed; editable-only (text-like
        # input/textarea/contentEditable, not disabled/readOnly);
        # focus verified before selectAll; execCommand results and
        # the post-value verified, never silent "typed".
        js = ("(()=>{%s%sconst _txt=%s,_conf=%s;"
              "const _tag=(e.tagName||'').toLowerCase(),"
              "_type=(e.type||'').toLowerCase();"
              "const _ed=e.isContentEditable||_tag==='textarea'||"
              "(_tag==='input'&&['','text','search','email','url','tel',"
              "'number','password'].includes(_type));"
              "if(!_ed||e.disabled||e.readOnly)return 'not_editable';"
              "if(_type==='password'&&!_conf)return 'password';"
              "const _cur=(e.value!==undefined?e.value:e.textContent)||'';"
              "if(_cur&&_cur!==_txt&&!_conf)return 'overwrite';"
              "e.focus();if(document.activeElement!==e)return 'type_failed';"
              "if(!document.execCommand('selectAll',false,null))"
              "return 'type_failed';"
              "if(!document.execCommand('insertText',false,_txt))"
              "return 'type_failed';"
              "const _after=(e.value!==undefined?e.value:e.textContent)||'';"
              "if(_after!==_txt)return 'type_unverified';"
              "return 'typed'})()"
              ) % (guard, self._unique_js(selector), json.dumps(text),
                   json.dumps(confirmed is True))
        r = self._eval(js, target)
        errors = {"url_mismatch": "cdp_url_mismatch",
                  "not_found": "cdp_selector_not_found",
                  "ambiguous": "cdp_selector_ambiguous",
                  "bad_selector": "cdp_bad_selector",
                  "not_editable": "cdp_not_editable",
                  "password": "cdp_password_needs_confirmed_true",
                  "overwrite": "cdp_overwrite_needs_confirmed_true",
                  "type_failed": "cdp_type_failed",
                  "type_unverified": "cdp_type_unverified"}
        if r in errors:
            raise PlanError(errors[r])
        if r != "typed":
            raise PlanError("cdp_eval_failed")
        return r


# ------------------------------------------------------------------ executor
class Executor:
    def __init__(self, backend, base_dir, cache_ttl_s=CACHE_TTL_S, clock=time.time,
                 cdp=None):
        self.backend = backend
        self.base = os.path.abspath(base_dir)
        self.cache_ttl_s = cache_ttl_s
        self.clock = clock
        self.cdp = cdp or CdpRoute()
        self.cancel_event = threading.Event()
        # Cycle 669: a cancel landing while a plan was validating (or
        # claiming its plan_id) was erased by the unconditional
        # cancel_event.clear() before the steps, so the plan executed
        # anyway (proven: click landed). Generation + lock make the
        # check-and-clear atomic against cancel().
        self._cancel_gen = 0
        self._cancel_lock = threading.Lock()
        self.plan_lock = threading.Lock()
        self._plan_deadline = None  # cycle 659: set per run_plan
        os.makedirs(base_dir, exist_ok=True)
        self.cache_file = os.path.join(base_dir, "selector-cache.json")
        self.audit_file = os.path.join(base_dir, "audit-v2.jsonl")
        self.plans_file = os.path.join(base_dir, "executed-plans.json")
        self.macros_file = os.path.join(base_dir, "macros.json")
        # Cycle 753 + council 3/3 adopt-narrowed: out-of-band stop
        # latch (751 parked residual). A STOP file in the base dir,
        # created by an independent local actor (Yassin at the
        # keyboard / supervisor / separate SSH channel -- NOT via
        # executor HTTP, which is exactly what may be saturated),
        # refuses new plans and stops a running one at the next
        # cooperative boundary. Latched across restarts, never
        # auto-deleted or expired: only operator removal resumes.
        # Honest limit: cooperative brake, not a hard stop -- a
        # blocking backend syscall or a step past its last check
        # can still land; supervisor kill stays the hard resort.
        self.stop_file = os.path.join(base_dir, "STOP")
        self._stop_stat_error = False
        self._stop_refusals = 0
        self._stop_releases = 0  # cycle 755: visible release count
        self._stop_seen_in_run = False  # cycle 754 disclosure latch
        self.cache = self._load(self.cache_file, {})
        self.macros = self._load(self.macros_file, {})
        # Council 669 condition: dict-or-default is safe for cache but
        # fail-open for the replay ledger -- a corrupt/wrong-shape
        # executed-plans.json silently forgotten lets an executed
        # non-idempotent plan_id run again. Existing-but-corrupt
        # ledger: quarantine (evidence preserved), audit, and refuse
        # plan_id plans in this process until repaired/reset.
        # Cycle 741 + council 2/3 adopt-narrowed (C park dissent
        # recorded): state readers were unbounded (16.3MB cache /
        # 11.1MB ledger loaded in full, ledger twice). One bounded
        # load now: oversize ledger takes the SAME corrupt path --
        # never a silent {} -- and a failed quarantine rename still
        # refuses in-memory. Macros are never written back, so an
        # oversize macros file defaults in memory only, untouched.
        self._ledger_corrupt = False
        self._audit_degraded = False
        # Cycle 756: sticky persistence latches (health-visible).
        # Ledger latch clears only on a successful ledger save --
        # every ledger save writes the whole current snapshot under
        # plan_lock, so it always flushes any retained done record;
        # a cache save never clears it (separate latch, council B).
        self._ledger_degraded = False
        self._cache_degraded = False
        self._audit_lock = threading.RLock()  # cycle 745: rotation atomicity
        self.executed = {}
        if os.path.exists(self.plans_file):
            try:
                _raw_bytes = _read_state_bytes(self.plans_file,
                                               MAX_STATE_BYTES)
                if len(_raw_bytes) > MAX_STATE_BYTES:
                    raise ValueError("oversize")
                _raw = json.loads(_raw_bytes)
                if not isinstance(_raw, dict):
                    raise ValueError("wrong_shape")
                self.executed = _raw
            except Exception as _e:
                self._ledger_corrupt = True
                self.executed = {}
                try:
                    os.replace(self.plans_file,
                               self.plans_file + ".corrupt-"
                               + time.strftime("%Y%m%dT%H%M%S"))
                except Exception:
                    pass
                self.audit({"event": "ledger_corrupt_quarantined",
                            "reason": str(_e)[:40]})

    @staticmethod
    def _load(path, default):
        # Cycle 669: valid JSON of the wrong shape (e.g. a list in
        # selector-cache.json from a truncated/hand-edited copy) was
        # trusted -- click_xy clicked first, then cache_put raised
        # "list indices...", so the step failed after the click landed
        # and a replay would click twice (proven). State files are
        # dicts or they are empty.
        # Cycle 741: bounded binary read is the authority (stat-then-
        # read is a TOCTOU race); oversize/corrupt/nested-JSON all
        # land on the same default for disposable state. The ledger
        # does NOT use this path (see __init__ corrupt handling).
        try:
            raw = _read_state_bytes(path, MAX_STATE_BYTES)
            if len(raw) > MAX_STATE_BYTES:
                return default
            data = json.loads(raw)
            return data if isinstance(data, dict) else default
        except Exception:
            return default

    def _save(self, path, data):
        # Cycle 742: unique exclusive tmp (see _atomic_write_text);
        # the old predictable "<path>.tmp" symlink truncated victims.
        _atomic_write_text(path, json.dumps(data, ensure_ascii=False,
                                            indent=1))

    def _save_ledger(self, data):
        # Cycle 756 (proven): unguarded ledger _save raised out of
        # run_plan -- claim-save failure stuck plan_id 'started'
        # with zero steps (resubmit duplicate forever), done-save
        # failure turned a landed click into HTTP 500 (invites
        # non-idempotent retry) and skipped terminal audit.
        # Council 3/3 adopt-narrowed: never raise; failure sets the
        # sticky latch, success (whole-snapshot write under
        # plan_lock) clears it. _atomic_write_text raises only
        # before os.replace, so a failed claim save left the old
        # ledger intact and the refusal is honestly retryable;
        # directory-fsync durability stays best-effort (parked).
        try:
            self._save(self.plans_file, data)
        except Exception:
            self._ledger_degraded = True
            return False
        self._ledger_degraded = False
        return True

    def _save_cache(self):
        # Cycle 756: cache is disposable and click_cached re-binds
        # identity live before clicking (load-bearing), so a cache
        # save failure must never mask a refusal category or fail
        # a step whose in-memory update succeeded. OSError only --
        # serialization bugs still surface. Separate latch: cache
        # trouble is a canary, not ledger degradation.
        try:
            self._save(self.cache_file, self.cache)
        except OSError:
            self._cache_degraded = True
            return False
        self._cache_degraded = False
        return True

    def audit(self, record, clears_degraded=False):
        # Cycle 742 + council: never append through a link or into a
        # non-regular/hardlinked audit path (victim untouched), and
        # never raise into cancel/safety paths -- refusal latches
        # _audit_degraded (health state_degraded) and is loud on
        # stderr.
        # Cycle 743 + council 3/3: the parked no-audit-no-execution
        # gate is built -- run_plan writes plan_started before any
        # step and refuses on failure (proven before: audit symlink
        # + click_xy executed ok=True with zero audit record). Only
        # a successful plan_started clears the degraded latch, and
        # it records the gap; cancel/dry_run never clear it.
        # Cycle 745 + council 3/3 adopt-narrowed: audit appended
        # forever (proven: 21.6MB file kept growing, no cap) --
        # disk-fill would trip the 743 gate and block every plan,
        # and pre-744 unsalted text_hashes were retained forever.
        # Rotation only at the plan_started boundary (never split
        # a plan across generations), one archive (.1), archive
        # path fenced like the audit path, close-before-replace
        # (Windows sharing), fresh file O_EXCL, marker+record+gap
        # in one write+fsync. A legacy file over 2x cap is purged,
        # not archived (its hashes must not survive as .1); normal
        # overshoot is bounded by one plan's records, so >2x cap
        # can only be legacy/flood residue. Any rotation failure
        # is an audit failure: latch set, gate blocks, cancel free.
        # Parked: rotation_seq/archive-hash chain, anti-flood
        # second-rotation latch (needs measured plan rate),
        # compressed archives, Windows sharing-violation retry.
        with self._audit_lock:
            return self._audit_locked(record, clears_degraded)

    def _audit_locked(self, record, clears_degraded=False):
        def stamp(rec):
            rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **rec}
            if rec.get("error"):
                rec["error"] = _sanitize_error(rec["error"])
            return rec
        record = stamp(record)
        fd = None
        try:
            if os.path.lexists(self.audit_file):
                _state_lstat(self.audit_file, single_link=True)
            fd = os.open(self.audit_file,
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND
                         | getattr(os, "O_NONBLOCK", 0)
                         | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_BINARY", 0), 0o600)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) \
                    or getattr(fst, "st_nlink", 1) > 1:
                raise ValueError("audit_not_regular")
            rotated = None
            if record.get("event") == "plan_started" \
                    and 0 < MAX_AUDIT_BYTES <= fst.st_size:
                prev_bytes = fst.st_size
                os.close(fd); fd = None
                lst = _state_lstat(self.audit_file, single_link=True)
                if lst.st_ino and (lst.st_dev, lst.st_ino) != \
                        (fst.st_dev, fst.st_ino):
                    raise ValueError("audit_swapped")
                archive = self.audit_file + ".1"
                replaced = None
                if os.path.lexists(archive):
                    ast = _state_lstat(archive, single_link=True)
                    if ast.st_ino and (ast.st_dev, ast.st_ino) == \
                            (fst.st_dev, fst.st_ino):
                        raise ValueError("audit_archive_same_file")
                    replaced = ast.st_size
                if prev_bytes > 2 * MAX_AUDIT_BYTES:
                    os.remove(self.audit_file)  # legacy purge, see above
                    retained, replaced = False, None
                else:
                    os.replace(self.audit_file, archive)
                    retained = True
                rotated = stamp({
                    "event": "audit_rotated", "prev_bytes": prev_bytes,
                    "cap_bytes": MAX_AUDIT_BYTES,
                    "archive_retained": retained,
                    "replaced_archive_bytes": replaced})
                fd = os.open(self.audit_file,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_APPEND
                             | getattr(os, "O_NONBLOCK", 0)
                             | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_BINARY", 0), 0o600)
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_size != 0 \
                        or getattr(fst, "st_nlink", 1) > 1:
                    raise ValueError("audit_not_fresh")
            records = ([rotated] if rotated else []) + [record]
            if clears_degraded and self._audit_degraded:
                records.append(stamp({"event": "audit_gap_recovered"}))
            data = "".join(json.dumps(r, ensure_ascii=False) + "\n"
                           for r in records).encode("utf-8")
            while data:  # os.write may write partially
                data = data[os.write(fd, data):]
            os.fsync(fd)  # durable before execution relies on it
            os.close(fd); fd = None
            if rotated and os.name != "nt":
                try:  # rename durability, best effort (POSIX only)
                    dfd = os.open(os.path.dirname(self.audit_file)
                                  or ".", os.O_RDONLY)
                    try:
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
                except Exception:
                    pass
            if clears_degraded and self._audit_degraded:
                self._audit_degraded = False
            return True
        except Exception as e:
            if fd is not None:
                try:
                    os.close(fd)
                except Exception:
                    pass
            self._audit_degraded = True
            print(f"AUDIT DEGRADED: {type(e).__name__}: {e}",
                  file=sys.stderr)
            return False

    # ---- validation
    def validate(self, plan):
        if not isinstance(plan, dict):
            raise PlanError("plan_not_object")
        steps = plan.get("steps")
        if not isinstance(steps, list) or not steps:
            raise PlanError("steps_missing")
        if len(steps) > MAX_STEPS:
            raise PlanError("too_many_steps")
        if set(plan) - PLAN_KEYS:
            raise PlanError("unknown_plan_key")
        if plan.get("plan_id") is not None and not isinstance(plan["plan_id"], str):
            raise PlanError("plan_id_not_string")
        if isinstance(plan.get("plan_id"), str) \
                and len(plan["plan_id"]) > MAX_PLAN_ID:
            # Cycle 758 (council 757): never truncate (collisions);
            # refused before audit echo/claim, zero steps.
            raise PlanError("plan_id_too_long")
        if any(s.get("verb") in NON_IDEMPOTENT for s in steps if isinstance(s, dict)) \
                and not plan.get("plan_id"):
            raise PlanError("plan_id_required_for_non_idempotent")
        # Cycle 672: JSON truthiness is not a boolean -- the string
        # "false" is truthy in Python, so override_activity="false"
        # bypassed the Yassin-activity guard (click landed while he
        # was active, proven) and dry_run="false" dry-ran. Flags are
        # bool or the plan is refused before any step; observe is an
        # enum, not a silently-ignored string; bool is not an int
        # limit/deadline either (isinstance(True, int) is True).
        for flag in ("override_activity", "dry_run", "screenshot_on_failure"):
            if flag in plan and not isinstance(plan[flag], bool):
                raise PlanError(f"{flag}_not_bool")
        if plan.get("observe", "none") not in ("none", "diff", "text"):
            raise PlanError("observe_invalid")
        limit = plan.get("limit", 80)
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not (1 <= limit <= 300):
            raise PlanError("limit_invalid")
        if isinstance(plan.get("scope"), str) \
                and len(plan["scope"]) > MAX_SCOPE:
            raise PlanError("scope_too_long")  # cycle 760, before scans
        if "scope" in plan and (not isinstance(plan["scope"], str)
                                or not _visible(plan["scope"])):
            # Cycle 689: scope=" " substring-matches any spaced title
            # -- a wildcard wearing a scope's clothes (step site too).
            raise PlanError("scope_invalid")
        deadline = plan.get("deadline_s", DEFAULT_DEADLINE_S)
        if not isinstance(deadline, (int, float)) or isinstance(deadline, bool) \
                or not (1 <= deadline <= MAX_DEADLINE_S):
            raise PlanError("deadline_invalid")
        for i, s in enumerate(steps):
            self._validate_step(s, i, plan_scope=plan.get("scope"))
        return steps

    def _validate_step(self, s, i, depth=0, plan_scope=None):
        if not isinstance(s, dict):
            raise PlanError(f"step_{i}_not_object")
        bad = FORBIDDEN_KEYS & set(s)
        if bad:
            raise PlanError(f"step_{i}_forbidden_key")
        verb = s.get("verb")
        if verb not in ALLOWED_VERBS:
            raise PlanError(f"step_{i}_verb_not_allowed")
        if isinstance(s.get("scope"), str) and len(s["scope"]) > MAX_SCOPE:
            raise PlanError(f"step_{i}_scope_too_long")  # cycle 760
        if "scope" in s and (not isinstance(s["scope"], str)
                             or not _visible(s["scope"])):
            raise PlanError(f"step_{i}_scope_invalid")
        if isinstance(s.get("expect_text"), str) \
                and len(s["expect_text"]) > MAX_EXPECT_TEXT:
            # Cycle 760: before any identity tokenization of it.
            raise PlanError(f"step_{i}_expect_text_too_long")
        if verb == "cache_selector":
            # Cycle 760 council: effective scope mirrors runtime
            # (step scope else plan scope else "foreground"); >256
            # can never be stored (759), refuse before bind, not
            # late at cache_put. Non-cache verbs keep MAX_SCOPE.
            eff_scope = s.get("scope", plan_scope
                              if plan_scope is not None else "foreground")
            if isinstance(eff_scope, str) \
                    and len(eff_scope) > MAX_CACHE_SCOPE:
                raise PlanError(f"step_{i}_cache_scope_too_long")
        # Cycle 760 council backstop: known string fields are capped
        # tighter elsewhere (text legit to MAX_TEXT); a future or
        # foreign string field cannot re-open the uncapped class.
        if any(isinstance(v, str) and len(v) > MAX_FIELD_BACKSTOP
               for k, v in s.items() if k not in (
                   "text", "expect_url", "name", "cache_key", "selector",
                   "expect_title", "scope", "expect_text", "app", "verb")):
            raise PlanError(f"step_{i}_field_too_long")
        # Cycle 672: same truthiness class at step level --
        # first="false" bypassed click_text's ambiguity guard and
        # clicked the first of two "Save" elements (proven);
        # verify_payload=0 silently dropped the send payload check.
        for flag in ("first", "verify_payload", "confirmed"):
            if flag in s and not isinstance(s[flag], bool):
                raise PlanError(f"step_{i}_{flag}_not_bool")
        if "on_fail" in s and s["on_fail"] not in ("skip", "stop"):
            raise PlanError(f"step_{i}_on_fail_invalid")
        if verb in DANGEROUS_VERBS and s.get("confirmed") is not True:
            raise PlanError(f"step_{i}_needs_confirmed_true")
        if verb in DANGEROUS_VERBS and s.get("on_fail") == "skip":
            raise PlanError(f"step_{i}_dangerous_cannot_skip")
        if set(s) - STEP_KEYS:
            raise PlanError(f"step_{i}_unknown_key")
        if not isinstance(s.get("retry", 0), int) or isinstance(s.get("retry"), bool) \
                or not (0 <= s.get("retry", 0) <= 3):
            raise PlanError(f"step_{i}_bad_retry")
        if verb in NON_IDEMPOTENT and s.get("retry", 0) > 0:
            raise PlanError(f"step_{i}_non_idempotent_cannot_retry")
        if verb in ("open_app", "close_app", "read_window"):
            if s.get("app") not in APP_RECIPES:
                raise PlanError(f"step_{i}_app_not_allowlisted")
            if verb == "close_app" and not APP_RECIPES[s["app"]]["closable"]:
                raise PlanError(f"step_{i}_app_not_closable")
            if verb == "open_app" and not APP_RECIPES[s["app"]]["launch"]:
                raise PlanError(f"step_{i}_app_not_launchable")
            if verb == "close_app" and not (isinstance(s.get("expect_title"), str)
                                            and s["expect_title"].strip()
                                            and len(s["expect_title"]) <= 500):
                # Council 674: a unique hint match can still be the
                # uniquely WRONG window (only Yassin's draft open).
                # Closing names the exact window title it may close.
                raise PlanError(f"step_{i}_close_needs_expect_title")
        if verb in ("click_xy", "move", "cache_selector"):
            for k in ("x", "y"):
                # Council 672: coordinates are integral -- x=10.9 was
                # silently truncated by int() at click time.
                if not isinstance(s.get(k), int) \
                        or isinstance(s.get(k), bool) \
                        or not (0 <= s[k] <= 10000):
                    raise PlanError(f"step_{i}_bad_{k}")
        if verb in ("cache_selector", "click_cached") and not isinstance(s.get("cache_key"), str):
            raise PlanError(f"step_{i}_missing_cache_key")
        # Cycle 661: click_xy's optional cache_key was never validated --
        # an unhashable key (list) clicked first, then cache_put raised,
        # so the step reported failure after the click had landed (a
        # caller replaying with a new plan_id would click twice). Any
        # cache_key present must be a non-empty string, before any step.
        if "cache_key" in s and (not isinstance(s["cache_key"], str)
                                 or not _visible(s["cache_key"])
                                 or len(s["cache_key"]) > MAX_CACHE_KEY):
            # Cycle 689 council: blank cache key = collision-prone
            # identity; same visible-blank rule as text/scope.
            # Cycle 759 (proven): uncapped key -- one 250k-char key
            # stored ok, six made selector-cache.json 1.5MB, restart
            # load cap silently emptied the whole cache incl. legit
            # entries. Cap everywhere cache_key appears, never
            # truncate (collisions), refuse before any step.
            raise PlanError(f"step_{i}_bad_cache_key")
        if verb in ("wait_for_text", "assert_text", "assert_absent", "click_text", "if_text"):
            if not isinstance(s.get("text"), str) or not s["text"] or len(s["text"]) > 500:
                raise PlanError(f"step_{i}_missing_text")
            if not _visible(s["text"]) or \
                    not _folded(_visible(s["text"])):
                # Cycle 693 council: diacritic/tatweel-only needle
                # folds to nothing -- same universal-match class.
                # Cycle 689 + council 3/3: visible-blank needle was a
                # universal match -- wait_for_text " " passed instantly
                # as a gate, if_text " " took the then-branch,
                # assert_text " " probe-failed so on_fail="skip"
                # laundered it, assert_absent " " could never pass,
                # click_text " " refused only incidentally via label
                # identity (proven all). send/type_paste closed this
                # class in 681/682; the probe/click verbs had not.
                # Validation refusal, never a skippable probe. Floor
                # is visible>=1: "7"/"+"/"OK" stay legit needles;
                # short-needle specificity ("e") is a named residual.
                raise PlanError(f"step_{i}_blank_text_forbidden")
        if verb in ("type_paste", "send", "submit", "cdp_type"):
            if not isinstance(s.get("text"), str) or len(s["text"]) > MAX_TEXT:
                raise PlanError(f"step_{i}_bad_text")
        if verb == "type_paste" and isinstance(s.get("text"), str):
            # Cycle 675: send forbids newline and key Enter needs
            # confirmed+expect_text, but type_paste pasted arbitrary
            # multiline text unconfirmed into the foreground (proven:
            # "del file\r" ok) -- pasted into a terminal each line
            # EXECUTES, into a chat/form it submits. A newline in a
            # paste is Enter by composition: same gate as Enter.
            # Other C0 controls (ESC etc.) have no legit paste use.
            # Cycle 682: single-line paste was the last text-entry
            # verb with zero destination identity (proven: pasted ok
            # into a Sign-in/Password foreground, blank text pasted
            # ok, stale expect_text silently ignored). Council 682
            # 3/3: identity for every paste, blank refused, bidi
            # overrides/C1 controls forbidden anywhere (invisible
            # content alteration), confirmed stays multiline-only.
            if not _visible(s["text"]):
                raise PlanError(f"step_{i}_paste_blank_text_forbidden")
            if _has_forbidden_control(s["text"], allow="\n\r\t\u0085"):
                raise PlanError(f"step_{i}_paste_control_char_forbidden")
            if any(c in s["text"] for c in "\n\r\t\u2028\u2029\u0085"):
                if s.get("confirmed") is not True:
                    raise PlanError(f"step_{i}_multiline_paste_needs_confirmed_true")
                if not (isinstance(s.get("expect_text"), str)
                        and _identity_len(s["expect_text"]) >= 3):
                    raise PlanError(f"step_{i}_multiline_paste_needs_expect_text")
            elif not (isinstance(s.get("expect_text"), str)
                      and _identity_len(s["expect_text"]) >= 3):
                raise PlanError(f"step_{i}_type_paste_needs_expect_text")
        if verb in ("send", "submit"):
            # Cycle 681: blank send pressed Enter on Yassin's
            # pre-existing draft (proven ok, payload check vacuous),
            # and expect_text " "/"a" is vacuous identity (proven
            # ok+Enter) -- same >=3 floor as click binding. No
            # override: submitting an existing draft is a distinct
            # future verb with draft readback, never blank send.
            if isinstance(s.get("text"), str) and not _visible(s["text"]):
                raise PlanError(f"step_{i}_send_blank_text_forbidden")
            if not isinstance(s.get("expect_text"), str) \
                    or _identity_len(s["expect_text"]) < 3:
                raise PlanError(f"step_{i}_send_needs_expect_text")
            if isinstance(s.get("text"), str) and any(
                    c in s["text"] for c in "\n\r\u2028\u2029\u0085"):
                raise PlanError(f"step_{i}_send_newline_forbidden")
            # Cycle 690: tab/ESC/C0/C1/bidi in send text passed
            # validation, pasted, and Enter followed (proven).
            # Single-line verb: no whitespace class is content here
            # except plain space; tabbed/multiline content routes
            # to type_paste's confirmed class, never send.
            if isinstance(s.get("text"), str) and \
                    _has_forbidden_control(s["text"]):
                raise PlanError(f"step_{i}_send_control_char_forbidden")
        if verb == "cdp_type" and isinstance(s.get("text"), str):
            # Cycle 690: blank cdp_type is deletion (selectAll +
            # insertText("")), not insertion -- a clear-field verb
            # must be named/confirmed/auditable, parked in queue.
            # Newline stays allowed: insertText is content, not an
            # Enter keystroke (textarea legit), and the JS
            # post-value check refuses silent stripping. Tab and
            # control/bidi refuse like every text-entry verb.
            if not _visible(s["text"]):
                raise PlanError(f"step_{i}_cdp_type_blank_text_forbidden")
            if _has_forbidden_control(s["text"], allow="\n"):
                raise PlanError(f"step_{i}_cdp_type_control_char_forbidden")
        # Cycle 673: one dangerous-label list for click_text, the CDP
        # selector check and the in-page CDP label check -- divergent
        # lists are how ".btn" -> "Delete account" slipped through.
        if verb == "click_text" and isinstance(s.get("text"), str) and \
                CdpRoute._dangerous_label(s["text"]) \
                and s.get("confirmed") is not True:
            raise PlanError(f"step_{i}_dangerous_label_needs_confirmed_true")
        if verb == "cdp_click" and isinstance(s.get("selector"), str) and \
                CdpRoute._dangerous_label(s["selector"]) \
                and s.get("confirmed") is not True:
            raise PlanError(f"step_{i}_dangerous_selector_needs_confirmed_true")
        if verb in ("click_cached", "cache_selector") and not (
                isinstance(s.get("expect_text"), str)
                and _identity_len(s["expect_text"]) >= 3):
            # Cycle 678: cache_selector stored blind coords and
            # click_cached clicked them with expect_text merely
            # present somewhere in scope -- the laundering path
            # around click_xy's point binding (proven: cached
            # "Delete account" coords clicked under expect "Save").
            raise PlanError(f"step_{i}_{verb}_needs_expect_text")
        if verb == "move":
            # Cycle 679 + council: hover binds its destination like a
            # click (no blind/parking exception -- "empty" coords can
            # sit on unlabeled controls or a drag destination; park on
            # a named benign element). No confirmed gate: hover is not
            # activation and spending confirmed on it trains reflexive
            # confirmed=true; activation verbs re-bind/re-gate alone.
            if not (isinstance(s.get("expect_text"), str)
                    and _identity_len(s["expect_text"]) >= 3):
                raise PlanError(f"step_{i}_move_needs_expect_text")
            if "cache_key" in s:
                raise PlanError(f"step_{i}_move_cache_key_forbidden")
        if verb == "click_xy":
            # Cycle 677: click_xy was the only click path with zero
            # destination identity -- blind coordinates clicked ok in
            # a "Delete account?" dialog, and an expect_text naming a
            # different (stale-snapshot) window was silently ignored
            # (proven both). Council 677: expect_text presence alone
            # is not identity (window holds "Save" and "Delete", point
            # hits Delete) -- runtime binds the point to the unique
            # element centered there, label must match expect_text.
            if not (isinstance(s.get("expect_text"), str)
                    and _identity_len(s["expect_text"]) >= 3):
                # Trivial expect ("a"/"OK") matches almost anywhere.
                raise PlanError(f"step_{i}_click_xy_needs_expect_text")
            if "cache_key" in s:
                # Council 677: no cache laundering -- a coordinate
                # click must not mint a trusted cached selector.
                raise PlanError(f"step_{i}_click_xy_cache_key_forbidden")
        if verb == "key":
            if not isinstance(s.get("vk"), int) or isinstance(s.get("vk"), bool) \
                    or not (1 <= s["vk"] <= 254):
                raise PlanError(f"step_{i}_bad_vk")
            if s["vk"] not in ALLOWED_VK:
                # Council 683: default-deny -- modifiers, Win/Alt,
                # shell-global, IME/PACKET exotics and every
                # unclassified codepoint are refused, not gated.
                raise PlanError(f"step_{i}_vk_blocked")
            if s["vk"] in CONFIRMED_VK and s.get("confirmed") is not True:
                raise PlanError(f"step_{i}_vk_needs_confirmed_true")
            # Council 676: whitespace expect_text substring-matches
            # almost any window -- identity check vacuous (Enter too).
            if s["vk"] in EXPECT_VK and not (isinstance(s.get("expect_text"), str) and _identity_len(s["expect_text"]) >= 3):
                raise PlanError(f"step_{i}_activation_key_needs_expect_text")
        if verb == "wait_ms":
            if not isinstance(s.get("ms", 500), int) \
                    or isinstance(s.get("ms"), bool) \
                    or not (0 <= s.get("ms", 500) <= 10000):
                raise PlanError(f"step_{i}_bad_ms")
        if verb == "wait_for_text":
            if not isinstance(s.get("timeout_s", 30), (int, float)) \
                    or isinstance(s.get("timeout_s"), bool) \
                    or not (0 < s.get("timeout_s", 30) <= WAIT_MAX_S):
                raise PlanError(f"step_{i}_bad_timeout")
            # Cycle 658: NaN poll passed the <0.05 check (all NaN compares
            # are False; json.loads accepts the NaN literal), then
            # Event.wait(nan) returned instantly = busy loop, 76,820 scans
            # in 0.3s vs 7 at poll 0.05. Non-finite poll is rejected.
            if not isinstance(s.get("poll_s", 0.05), (int, float)) \
                    or isinstance(s.get("poll_s"), bool) \
                    or not math.isfinite(s.get("poll_s", 0.05)) \
                    or s.get("poll_s", 0.05) < 0.05:
                raise PlanError(f"step_{i}_poll_too_fast")
        if verb in ("cdp_click", "cdp_type") and "first" in s:
            # Council 673: `first` is silently ignored by CDP verbs;
            # an author believing it applied re-creates the defect.
            raise PlanError(f"step_{i}_first_not_supported_for_cdp")
        if verb in ("cdp_click", "cdp_type"):
            if not isinstance(s.get("selector"), str) or not _visible(s["selector"]) or len(s["selector"]) > 500:
                raise PlanError(f"step_{i}_bad_selector")
            if not isinstance(s.get("expect_url"), str) or not s["expect_url"]:
                raise PlanError(f"step_{i}_cdp_needs_expect_url")
        if verb in ("cdp_click", "cdp_type", "cdp_page_text"):
            if isinstance(s.get("expect_url"), str) \
                    and len(s["expect_url"]) > MAX_EXPECT_URL:
                raise PlanError(f"step_{i}_expect_url_too_long")  # 760
            # Cycle 671 council: an invalid needle (bare label, query)
            # only failed at runtime, after earlier steps may already
            # have caused side effects. Validate the origin pin here.
            if not isinstance(s.get("expect_url"), str) \
                    or CdpRoute._parse_needle(s["expect_url"]) is None:
                raise PlanError(f"step_{i}_cdp_bad_expect_url")
        if verb in ("read_file", "list_dir"):
            if not isinstance(s.get("name"), str) or not _visible(s["name"]):
                raise PlanError(f"step_{i}_missing_name")
            if len(s["name"]) > MAX_NAME or any(
                    len(c) > MAX_NAME_COMPONENT
                    for c in re.split(r"[/\\]", s["name"])):
                # Cycle 760: before _scoped_path realpath-per-component
                # (200k name = 1.36s in validate under plan_lock).
                raise PlanError(f"step_{i}_name_too_long")
            self._scoped_path(s["name"])  # raises if escaping base
        if verb == "if_text":
            if depth >= 1:
                raise PlanError(f"step_{i}_if_text_too_deep")
            for branch in ("then", "else"):
                sub = s.get(branch, [])
                if not isinstance(sub, list) or len(sub) > 20:
                    raise PlanError(f"step_{i}_bad_{branch}")
                for j, ss in enumerate(sub):
                    self._validate_step(ss, j, depth + 1)
                    if ss.get("verb") not in ("wait_ms", "wait_for_text", "assert_text",
                                              "assert_absent", "snapshot_text",
                                              "snapshot_elements"):
                        raise PlanError(f"step_{i}_if_branch_read_only")
        if False:  # macros removed by council (baked confirmed/stale selectors)
            if not isinstance(s.get("name"), str) or not s["name"]:
                raise PlanError(f"step_{i}_missing_macro_name")
            if verb == "save_macro":
                sub = s.get("steps")
                if not isinstance(sub, list) or not sub or len(sub) > 20:
                    raise PlanError(f"step_{i}_bad_macro_steps")
                for j, ss in enumerate(sub):
                    self._validate_step(ss, j, depth + 1)
        if verb == "click_text" and "expect_text" in s and not (
                isinstance(s["expect_text"], str)
                and _identity_len(s["expect_text"]) >= 3):
            raise PlanError(f"step_{i}_click_text_expect_text_too_weak")
        # Council 690 (Executor): an identity needle carrying
        # tab/ESC/bidi can never honestly match a destination --
        # refuse at validation instead of a confusing runtime
        # mismatch (or a spoofed visual identity).
        if isinstance(s.get("expect_text"), str) and \
                _has_forbidden_control(s["expect_text"]):
            raise PlanError(f"step_{i}_expect_text_control_char_forbidden")
        # Cycle 688: foreign-key refusal last, so the specific named
        # refusals above (cache_key laundering, first-on-cdp, bool
        # flags) keep their precise errors. Branch steps: on_fail/
        # retry are run_plan machinery, never honored inside if_text
        # branches -- foreign there too.
        allowed = _COMMON_KEYS | STEP_ALLOWED_KEYS[verb]
        if depth > 0:
            allowed = allowed - {"on_fail", "retry"}
        foreign = sorted(set(s) - allowed)
        if foreign:
            raise PlanError(f"step_{i}_{foreign[0]}_not_for_{verb}")
        if verb == "delete":
            raise PlanError(f"step_{i}_delete_not_implemented")

    DENIED_FILES = {"token.txt", "audit-v2.jsonl", "executed-plans.json",
                    "selector-cache.json", "macros.json",
                    # cycle 753: the STOP latch -- plan file verbs
                    # must not read/enumerate it today, and any
                    # future write/delete verb inherits the denial
                    # (else it becomes a self-unlock).
                    "stop"}

    @staticmethod
    def _denied_name(base_name):
        # Cycle 663: Windows opens the same file for "TOKEN.TXT",
        # "token.txt." and "token.txt " (case-insensitive, trailing
        # dots/spaces stripped) and for the ADS form "token.txt:$DATA",
        # none of which matched DENIED_FILES case-sensitively.
        n = base_name.split(":", 1)[0].rstrip(". ").lower()
        # Cycle 665: _save writes "<denied>.tmp" then os.replace -- a
        # crash leaves a full copy of executed-plans/selector-cache/
        # macros under the sidecar name, which read in full (proven).
        # The sidecar of a denied file is denied too.
        # Cycle 737 + council 3/3 adopt-narrowed: the cycle-669
        # quarantine copy "executed-plans.json.corrupt-<ts>" was NOT
        # a .tmp sidecar, so read_file returned the full ledger and
        # list_dir revealed denied/quarantine names (both proven).
        # A denied base followed by a .tmp/.corrupt derivation (any
        # chaining/order/further suffix) inherits the denial;
        # ordinary "note.txt.corrupt-x" stays readable.
        if n in Executor.DENIED_FILES:
            return True
        return any(n.startswith(d + ".") and re.match(
            r"(?:tmp|corrupt)(?:[.\-].*)?$", n[len(d) + 1:])
            for d in Executor.DENIED_FILES)

    # Cycle 738 + council 3/3 adopt-narrowed: Windows reserved device
    # names open devices, not files -- read_file "con" blocks on
    # keyboard input past any plan deadline (FIFO in base proven to
    # hang the same way). Lexical, per-component, pre-touch: stem
    # before "." or ":" (ADS), trailing dots/spaces stripped as
    # Win32 strips them, superscript COM/LPT variants included.
    RESERVED_STEMS = ({"con", "prn", "aux", "nul", "conin$", "conout$"}
                      | {f"com{d}" for d in "0123456789¹²³"}
                      | {f"lpt{d}" for d in "0123456789¹²³"})

    @staticmethod
    def _reserved_component(component):
        stem = component.split(":", 1)[0].rstrip(". ")
        stem = stem.split(".", 1)[0].rstrip(". ").lower()
        return stem in Executor.RESERVED_STEMS

    def _stop_flag(self):
        # Cycle 753 council: lexists is NOT fail-closed (False on
        # permission/stat errors). Explicit lstat tri-state:
        # FileNotFoundError = absent; present (file/dir/link/FIFO,
        # content never parsed) or any other OSError = stop.
        try:
            os.lstat(self.stop_file)
        except FileNotFoundError:
            self._stop_stat_error = False
            return False
        except OSError:
            self._stop_stat_error = True
            self._stop_seen_in_run = True
            return True
        self._stop_stat_error = False
        self._stop_seen_in_run = True
        return True

    def _raise_if_stop(self):
        if self._stop_flag():
            raise PlanError("stop_flag")

    def _settle_claim(self, plan_id, err, steps_attempted, stage,
                      capture_done=False):
        # Cycle 755 (proven): STOP landing after the pre-plan check
        # but before the first step (audit/claim window) ran zero
        # steps yet burned the plan_id as failed -- resubmission
        # after operator removal got duplicate_plan_id, against the
        # 753 retryable design. Council 3/3 adopt-narrowed: release
        # only err == stop_flag with an authoritative run_step-entry
        # counter == 0 (never len(results)); audit the release
        # before deleting (audit failure keeps the burn); save a
        # copy and commit in-memory only on success (save failure
        # keeps the burn in memory and on disk, never a 500).
        # Cancel/deadline/observe errors stay burned: only the
        # operator latch has retryable semantics. Caller holds
        # plan_lock. Returns True iff released.
        if not plan_id:
            return False
        if err == "stop_flag" and steps_attempted == 0 and self.audit(
                {"event": "plan_id_released_stop", "plan_id": plan_id,
                 "stage": stage, "capture_done": capture_done}):
            new = dict(self.executed)
            new.pop(plan_id, None)
            if self._save_ledger(new):
                self.executed = new
                self._stop_releases += 1
                return True
            # fall through: burn stands, fail closed, latch set
        self.executed[plan_id] = {"ts": self.clock(),
                                  "status": "failed"}
        self._save_ledger(self.executed)  # in-memory burn stands
        return False

    def _check_deadline_cancel(self, after_paste=None):
        # Cycle 739 + council 3/3 adopt-narrowed: cooperative check
        # inside read_file/list_dir; one blocking syscall can still
        # overrun (documented residual, no hard guarantee claimed).
        # Cycle 763 + council 3/3: also the LAST check before every
        # delivery (see _run_step_inner) -- STOP/cancel/deadline
        # landing during the identity scan delivered anyway (proven
        # click/paste/key/move/open/close/cache; send alone was
        # protected since 753). after_paste names the partial state
        # (pasted, Enter withheld) like activity/modifier (685/684):
        # a plain cancelled invites blind retry into double paste.
        if self._stop_flag():
            raise PlanError(f"{after_paste}_stop_after_paste"
                            if after_paste else "stop_flag")
        if self.cancel_event.is_set():
            raise PlanError(f"{after_paste}_cancelled_after_paste"
                            if after_paste else "cancelled")
        if self._plan_deadline is not None \
                and self.clock() > self._plan_deadline:
            raise PlanError(f"{after_paste}_deadline_after_paste"
                            if after_paste else "plan_deadline_exceeded")

    def _raise_if_stop_or_cancel(self):
        # Cycle 763 council Q2 narrowed 2-1: post-capture disclosure
        # withholding on STOP/cancel (754 parity for observe);
        # deadline excluded -- refusing a completed idempotent read
        # destroys partial results and invites whole-plan retry.
        self._raise_if_stop()
        if self.cancel_event.is_set():
            raise PlanError("cancelled")

    def _scoped_path(self, name):
        if any(self._reserved_component(c)
               for c in re.split(r"[/\\]", name)):
            raise PlanError("path_denied")
        if self._denied_name(os.path.basename(name)):
            raise PlanError("path_denied")
        p = os.path.realpath(os.path.join(self.base, name))
        # Cycle 663: the denied check ran on the REQUESTED name only, so
        # a symlink inside the base pointing at token.txt / the audit
        # log read them in full (proven: link name passed, secret
        # returned). The resolved target's name must be checked too.
        if self._denied_name(os.path.basename(p)) \
                or self._reserved_component(os.path.basename(p)):
            raise PlanError("path_denied")
        base = os.path.realpath(self.base)
        if os.path.commonpath([p, base]) != base:
            raise PlanError("path_escapes_scope")
        # Cycle 664: name checks cannot see a HARDLINK -- an innocent
        # name (note.txt) hardlinked to token.txt / the audit log read
        # them in full (proven; realpath keeps the innocent name, so
        # the cycle-663 resolved-name check passes). Compare file
        # identity against every denied file in the base instead.
        if os.path.exists(p):
            # Cycle 737: identity scan covers denied-pattern entries
            # present in the base (quarantine/.tmp copies), not only
            # the originals -- a hardlink to the quarantine copy
            # aliased it after the original was moved away. Only
            # denied-pattern names are stat'ed (bounded scan);
            # a scan failure fails closed.
            try:
                candidates = [e for e in os.listdir(base)
                              if Executor._denied_name(e)]
            except OSError:
                raise PlanError("path_denied")
            for denied in candidates:
                try:
                    if os.path.samefile(p, os.path.join(base, denied)):
                        raise PlanError("path_denied")
                except OSError:
                    continue  # candidate vanished: nothing to alias
        return p

    # ---- selector cache (bound to scope + expiry)
    def _cache_entry_rank(self, key, e, now):
        # Cycle 759 council sweep order: 0 invalid/unreachable
        # (legacy >128 key, malformed, overlong stored field,
        # bad/future ts), 1 expired, 2 valid (oldest first).
        def _num(v):
            return isinstance(v, (int, float)) and not isinstance(v, bool) \
                and math.isfinite(v)
        if not isinstance(key, str) or len(key) > MAX_CACHE_KEY \
                or not isinstance(e, dict) \
                or not _num(e.get("x")) or not _num(e.get("y")) \
                or not _num(e.get("ts")) \
                or not (0 <= e["x"] <= 10000) or not (0 <= e["y"] <= 10000) \
                or e["ts"] > now + 300 \
                or not isinstance(e.get("scope"), str) or not e["scope"] \
                or len(e["scope"]) > MAX_CACHE_SCOPE \
                or not isinstance(e.get("label"), str) \
                or not e["label"].strip() or len(e["label"]) > 160 \
                or not isinstance(e.get("type", ""), str) \
                or len(e.get("type", "")) > MAX_CACHE_TYPE:
            return (0, 0.0)
        if now - e["ts"] > self.cache_ttl_s:
            return (1, e["ts"])
        return (2, e["ts"])

    def _cache_sweep(self, protect=None):
        # Cycle 759 + council 3/3 adopt-narrowed (741 parked cap):
        # no entry cap existed -- 3000 puts took 26.25s of whole-file
        # rewrites and ~7600 entries would cross the 1MiB load cap
        # and wipe the cache on restart (proven). First write sweeps
        # legacy state too: invalid, then expired, then oldest
        # (insertion order breaks ts ties), until count and
        # serialized-byte ceilings hold. The just-written entry is
        # protected; updating it in a valid at-cap cache evicts
        # nothing. Eviction abuse only forces re-caching --
        # click_cached re-binds live identity before any click.
        now = self.clock()
        order = sorted(
            (k for k in self.cache if k != protect),
            key=lambda k: self._cache_entry_rank(k, self.cache[k], now))
        # sorted() is stable: insertion order breaks equal ranks/ts.
        # Invalid/unreachable entries are dropped unconditionally
        # (council A/B: a legacy file just under the load cap must
        # not survive to wipe legit entries after new puts).
        while order and self._cache_entry_rank(
                order[0], self.cache[order[0]], now)[0] == 0:
            del self.cache[order.pop(0)]
        while order and len(self.cache) > MAX_CACHE_ENTRIES:
            del self.cache[order.pop(0)]
        while order and len(json.dumps(
                self.cache, ensure_ascii=False, indent=1).encode()) \
                > MAX_CACHE_BYTES:
            del self.cache[order.pop(0)]

    def cache_put(self, key, x, y, scope="foreground", label="", etype=""):
        # Cycle 678 + council: the verified live label/type are
        # stored as a consistency check only -- never authority;
        # click_cached re-binds against the live element.
        # Cycle 759 council: bound every stored field, refuse rather
        # than truncate; label>160 was already dead on arrival
        # (cache_get corrupt) yet reported "cached".
        if not isinstance(key, str) or not _visible(key) \
                or len(key) > MAX_CACHE_KEY:
            raise PlanError("bad_cache_key")
        if not isinstance(label, str) or not label.strip() \
                or len(label) > 160:
            raise PlanError("cache_label_too_long")
        if not isinstance(scope, str) or not scope \
                or len(scope) > MAX_CACHE_SCOPE:
            raise PlanError("cache_scope_too_long")
        if not isinstance(etype, str) or len(etype) > MAX_CACHE_TYPE:
            raise PlanError("cache_type_too_long")
        self.cache[key] = {"x": x, "y": y, "scope": scope, "ts": self.clock(),
                           "label": label, "type": etype}
        self._cache_sweep(protect=key)
        self._save_cache()

    def cache_get(self, key, scope=None):
        if key not in self.cache:
            raise PlanError("cache_miss")
        e = self.cache[key]
        # Cycle 669 + council condition: a malformed entry (hand-edited/
        # truncated state) raised KeyError/TypeError instead of failing
        # closed before any click, and finite-but-absurd coordinates
        # bypassed click_xy's 0..10000 bound. Corrupt entry (incl.
        # falsy 0/False/[], out-of-range coords, future ts that would
        # never expire, bad scope) is dropped, no click.
        def _num(v):
            return isinstance(v, (int, float)) and not isinstance(v, bool) \
                and math.isfinite(v)
        if isinstance(e, dict) and "label" not in e:
            # Council 678: pre-678 entries carry no verified label;
            # unverified coords must not survive the fix.
            del self.cache[key]
            self._save_cache()
            raise PlanError("cache_stale_recache_required")
        if not isinstance(e, dict) or not _num(e.get("x")) \
                or not _num(e.get("y")) or not _num(e.get("ts")) \
                or not (0 <= e["x"] <= 10000) or not (0 <= e["y"] <= 10000) \
                or e["ts"] > self.clock() + 300 \
                or not isinstance(e.get("scope"), str) or not e["scope"] \
                or len(e["scope"]) > MAX_CACHE_SCOPE \
                or not isinstance(e.get("label"), str) or not e["label"].strip() \
                or len(e["label"]) > 160 \
                or not isinstance(e.get("type", ""), str) \
                or len(e.get("type", "")) > MAX_CACHE_TYPE:
            del self.cache[key]
            self._save_cache()
            raise PlanError("cache_corrupt")
        # Cycle 660: the cache claimed scope binding but never enforced
        # it -- coords cached under scope "Settings" were clicked by a
        # foreground plan whose expect_text happened to match (proven:
        # click landed at the other window's coords). Fail closed on
        # mismatch; the entry stays for a later same-scope plan.
        if scope is not None and e.get("scope") != scope:
            raise PlanError("cache_scope_mismatch")
        if self.clock() - e["ts"] > self.cache_ttl_s:
            del self.cache[key]
            self._save_cache()
            raise PlanError("cache_expired")
        return e

    @staticmethod
    def _norm_label(text):
        return " ".join(_strip_marks(str(text).casefold()).split())

    def _bind_point(self, scope, limit, x, y, expect_text, prefix):
        # Cycle 678: one point-binding rule for click_xy and the
        # cache path -- unique element centered at the point, its
        # full label carries expect_text, and a negated label
        # ("Do not save" under expect "Save") refuses unless the
        # expect names the whole label.
        # Council 679: limit is plan-author-controlled down to 1 --
        # uniqueness over a 1-element scan is vacuous. Internal floor.
        near = [e for e in self.backend.elements(scope, max(limit, 80))
                if abs(e["x"] - x) <= 6 and abs(e["y"] - y) <= 6]
        if not near:
            raise PlanError(f"{prefix}_no_element_at_point")
        if len(near) > 1:
            raise PlanError(f"{prefix}_ambiguous_element")
        label = near[0]["text"]
        err = self._label_identity(expect_text, label)
        if err:
            raise PlanError(f"{prefix}_{err}")
        return near[0]

    def _label_identity(self, needle, label):
        """One label-identity predicate for every click path (council
        686): return None if `needle` denotes `label`, else
        "label_mismatch" / "negated_label". Substring containment is
        recall, never identity -- click_text was the one path checking
        neither rule, so "save" clicked "Do not save" and "saved"
        clicked "Unsaved changes" (proven)."""
        # Council 679: needle tokens must appear as label tokens.
        exp_tokens = CdpRoute._label_tokens(needle)
        if exp_tokens:
            if not exp_tokens <= CdpRoute._label_tokens(label):
                return "label_mismatch"
            # Council 686: digits vanish from tokenization, so
            # "Save 7" matched "Save 17". Digit runs are identity too.
            # Cycle 695: digit runs compared folded -- raw \d+ kept
            # "Save 123" != "Save ١٢٣" after _strip_marks folded.
            # Cycle 699: affixed numeric tokens, not bare digit
            # runs -- "Save 5" must not bind label "Save -5"/"5%".
            if not {tok for tok in _ordered_tokens(needle)
                    if any(c.isdigit() for c in tok)} <= \
                    {tok for tok in _ordered_tokens(label)
                     if any(c.isdigit() for c in tok)}:
                return "label_mismatch"
        else:
            # Tokenless needle ("7", "+"): substring fallback, but the
            # occurrence must not sit inside a longer alphanumeric run
            # -- "7" must not click "17", "+" must not click "+18".
            # Cycle 695: tokenless fallback on folded text too --
            # raw substring kept "١٢٣" from binding label "123".
            n, lab = _folded(_visible(needle)), _folded(label)
            pos = lab.find(n)
            while pos >= 0:
                before = lab[pos - 1] if pos > 0 else ""
                after = lab[pos + len(n)] if pos + len(n) < len(lab) else ""
                if not before.isalnum() and not after.isalnum():
                    break
                pos = lab.find(n, pos + 1)
            if pos < 0:
                return "label_mismatch"
        # A negated label names the opposite act; only naming the
        # whole label expresses intent to perform it.
        if self._norm_label(label) != self._norm_label(needle) and \
                CdpRoute._label_tokens(label) & \
                _NEGATION_TOKENS:
            return "negated_label"
        return None

    def _expect(self, text, scope, limit, category="refusal"):
        # Council 681: match the visible identity (" Calculator "
        # means Calculator); a blank needle fails closed, never
        # substring-matches everything.
        # Cycle 687: same code, two categories -- assert_text is a
        # probe (skippable), an input verb's destination identity is
        # a refusal (never skippable: proven type_paste mismatch
        # skipped, later click_xy proceeded and clicked).
        needle = _visible(text)
        if not needle or not self._identity_present(needle, scope, limit):
            raise PlanError("expect_text_mismatch", category=category)

    def _identity_present(self, needle, scope, limit):
        fn = lambda line: _text_identity(needle, line)
        match = getattr(self.backend, "contains_match", None)
        if match is not None:
            return match(scope, fn, limit)
        return any(fn(t) for t in self.backend.texts(scope, limit))

    def _identity_lines(self, needle, scope, limit):
        return {t for t in self.backend.texts(scope, limit)
                if _text_identity(needle, t)}

    def _require_foreground_scope(self, eff_scope):
        # Cycle 670: checks honoured the named scope (661) but delivery
        # never did -- paste/Enter/click land in the FOREGROUND window
        # while _wins(scope) matches any top-level window, so a send
        # verified in background "Alice" delivered to foreground "Bob"
        # and reported ok (proven). Input verbs with a named scope
        # fail closed unless that scope is the foreground title.
        if eff_scope == "foreground":
            return
        if eff_scope == "all":
            raise PlanError("scope_not_foreground")
        check = getattr(self.backend, "scope_is_unique_foreground", None)
        if check is None or not check(eff_scope):
            raise PlanError("scope_not_foreground")

    def _activity_guard(self, plan, verb, after_paste=False):
        # Cycle 685 + council 3/3: this ran only at step start, so
        # Yassin starting to type during the identity scan still got
        # the click/paste/Enter (proven: age flips 10s->0.2s inside
        # find_text_elements, click_text ok+clicked). move (679) and
        # the mouse/modifier guards (680/684) already re-check
        # pre-delivery; activity now does too, as the last check
        # before the first side effect (clipboard included). The
        # residual check-to-injection race is narrowed, not closed.
        # override_activity waives every phase (explicit consent);
        # after paste the refusal is a distinct partial error --
        # pasted, Enter withheld, never blind-retry into double paste.
        if verb not in ACTIVITY_GUARDED_VERBS or plan.get("override_activity") is True:
            return
        age = self.backend.last_input_age_s()
        own_age = self.clock() - getattr(self, "_last_own_input", 0)
        # GetLastInputInfo also sees our synthetic input: only refuse when the
        # recent input is NOT explained by our own last action.
        if age is not None and age < 2.0 and own_age > age + 0.5:
            raise PlanError(f"{verb}_activity_after_paste" if after_paste
                            else "yassin_active_on_pc")

    def _require_mouse_up(self, verb):
        # Cycle 680: checked early (fail-fast before slow identity
        # scans, council 2-1) and again immediately before delivery
        # (authoritative: a drag may start during the scan).
        down = getattr(self.backend, "mouse_button_down", None)
        if down is not None and down():
            raise PlanError(f"{verb}_mouse_button_down")

    def _require_modifier_up(self, verb, after_paste=False):
        # Cycle 684 + council 3/3: early fail-fast + authoritative
        # pre-delivery check (a modifier may be pressed during the
        # identity scan). Not waivable by override_activity or
        # confirmed -- they authorize the intended action, not a
        # modifier-altered variant. After paste (send/submit) a
        # brief release-poll distinguishes our own synthetic Ctrl
        # release registering late from a physical hold; refusal
        # then is a distinct partial error (pasted, Enter withheld)
        # so a caller never blind-retries into a double paste.
        down = getattr(self.backend, "modifier_down", None)
        if down is None or not down():
            return
        if after_paste:
            for _ in range(10):
                time.sleep(0.02)
                if not down():
                    return
            raise PlanError(f"{verb}_modifier_held_after_paste")
        raise PlanError(f"{verb}_modifier_held")

    # ---- one step
    def run_step(self, s, plan, scope, limit):
        # Council 674 (adv3): stamp own-input at verb COMPLETION --
        # stamped at start, a slow scan/launch made the next verb
        # false-refuse yassin_active_on_pc mid-gate. Only synthetic
        # INPUT_VERBS stamp; open/close never do (adv1).
        # Cycle 743: audit path can be swapped mid-plan after
        # plan_started landed; dangerous verbs re-prove it with a
        # step_intent record immediately before delivery (covers
        # if_text branches via this wrapper). Failure refuses the
        # step -- category refusal, never on_fail-skippable.
        # Cycle 746 + council 3/3: gate widened to every mutating
        # verb + cache_selector + read_file (AUDIT_GATED_VERBS);
        # proven click_xy executed unaudited after a mid-plan swap.
        # The intent write goes through the same fenced audit path
        # (O_NOFOLLOW + fstat regular/single-link, cycle 742), so a
        # swapped symlink refuses instead of absorbing the record.
        # Intent is not outcome: plan_id claim + final record carry
        # completion; a refusal mid-plan leaves partial state named
        # in steps/stopped_at, never blind-retryable.
        # Cycle 761 + council 3/3: deadline/cancel were checked only
        # between TOP-level steps, so nesting changed semantics --
        # deadline_s=1 with one if_text of 20 assert_absent substeps
        # (limit 300) returned ok after 11.06s, cancel at 1s was
        # ignored for 11.37s, 50 nested ifs ran 189.5s vs the 180s
        # default (all proven). Cooperative admission gate at every
        # step/substep boundary, before the audit-intent write (a
        # step that never starts writes no intent): no new work
        # starts after stop/cancel/deadline is observed. Honest
        # bound: an in-flight verb completes -- overshoot is one
        # whole verb (unbounded for a blocking backend fetch), not
        # a hard wall-clock guarantee; a final step finishing past
        # the deadline still reports ok (flipping completed work to
        # failure invites blind retry).
        self._check_deadline_cancel()
        if s["verb"] in AUDIT_GATED_VERBS and not self.audit(
                {"event": "step_intent", "verb": s["verb"]}):
            raise PlanError("audit_unavailable")
        extra = self._run_step_inner(s, plan, scope, limit)
        if s["verb"] in INPUT_VERBS:
            self._last_own_input = self.clock()
        return extra

    def _run_step_inner(self, s, plan, scope, limit):
        verb, b = s["verb"], self.backend
        self._activity_guard(plan, verb)
        if verb in MOUSE_UP_GUARDED_VERBS:
            self._require_mouse_up(verb)
        if verb in MODIFIER_GUARDED_VERBS:
            self._require_modifier_up(verb)
        if verb == "wait_ms":
            # Cycle 657: plain sleep ignored cancel for up to 10s (proven:
            # cancel at 0.1s during wait_ms 3000 still took the full 3s).
            # Event wait wakes on cancel; the step then fails cancelled.
            # Cycle 659: the plan deadline was only checked between steps,
            # so wait_ms 2000 inside deadline_s=1 ran the full 2s and
            # reported ok (proven). Cap the nap at the plan's remaining
            # time and fail plan_deadline_exceeded past it.
            want = min(int(s.get("ms", 500)), 10000) / 1000
            capped = False
            if self._plan_deadline is not None:
                remaining = self._plan_deadline - self.clock()
                if remaining < want:
                    want, capped = max(remaining, 0), True
            # Cycle 753: slice the nap so a STOP flag created
            # mid-wait bites within ~100ms, not at wait end.
            _end = time.monotonic() + want
            while True:
                self._raise_if_stop()
                _left = _end - time.monotonic()
                if _left <= 0:
                    break
                if self.cancel_event.wait(min(_left, 0.1)):
                    raise PlanError("cancelled")
            if capped:
                raise PlanError("plan_deadline_exceeded")
        elif verb == "click_xy":
            # Cycle 677 + council: bind the POINT, not just the
            # window. The unique element centered at (x,y) (snapshot
            # centers are exact; 6px tolerance for rounding) must
            # carry expect_text in its label and pass the dangerous
            # gate -- coordinates from a stale snapshot refuse.
            eff_scope = s.get("scope", scope)
            self._require_foreground_scope(eff_scope)
            label = self._bind_point(eff_scope, limit, s["x"], s["y"],
                                     s["expect_text"], "click_xy")["text"]
            if s.get("confirmed") is not True and \
                    CdpRoute._dangerous_label(label):
                raise PlanError(
                    "click_xy_dangerous_label_needs_confirmed_true")
            self._require_foreground_scope(eff_scope)
            self._require_mouse_up(verb)
            self._require_modifier_up(verb)
            self._activity_guard(plan, verb)  # cycle 685 pre-delivery
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            b.click(s["x"], s["y"])
            return {"clicked": label[:80]}
        elif verb == "move":
            eff_scope = s.get("scope", scope)
            self._require_foreground_scope(eff_scope)
            el = self._bind_point(eff_scope, limit, s["x"], s["y"],
                                  s["expect_text"], "move")
            # Council 679: bind scan is slow -- re-run activity guard
            # and foreground check immediately before delivery, refuse
            # while a mouse button is physically down (held drag; not
            # waivable by override_activity), land on the bound center.
            self._activity_guard(plan, verb)
            self._require_foreground_scope(eff_scope)
            self._require_mouse_up(verb)
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            b.move(el["x"], el["y"])
            return {"hovered": el["text"][:80]}
        elif verb == "cache_selector":
            # Cycle 678 + council: caching binds the point to the
            # live element exactly like a click; background-scope
            # coords cannot be verified and refuse. confirmed here
            # grants no later authority (never stored).
            eff_scope = s.get("scope", scope)
            self._require_foreground_scope(eff_scope)
            el = self._bind_point(eff_scope, limit, s["x"], s["y"],
                                  s["expect_text"], "cache_selector")
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            self.cache_put(s["cache_key"], el["x"], el["y"], eff_scope,
                           el["text"], el.get("type", ""))
            return {"cached": el["text"][:80]}
        elif verb == "click_cached":
            # Cycle 660: honour the step scope. Cycle 678: cached
            # coords are a locator hint only -- re-bind live, full
            # label must equal the stored verified label, dangerous
            # gate on the full live label with click-time confirmed,
            # click the freshly verified center. Identity failure
            # evicts the entry.
            eff_scope = s.get("scope", scope)
            self._require_foreground_scope(eff_scope)
            e = self.cache_get(s["cache_key"], eff_scope)
            try:
                el = self._bind_point(eff_scope, limit, e["x"], e["y"],
                                      s["expect_text"], "click_cached")
                if self._norm_label(el["text"]) != self._norm_label(e["label"]) \
                        or (e.get("type") and el.get("type", "") != e["type"]):
                    raise PlanError("click_cached_identity_mismatch")
            except PlanError:
                self.cache.pop(s["cache_key"], None)
                self._save_cache()
                raise
            if s.get("confirmed") is not True and \
                    CdpRoute._dangerous_label(el["text"]):
                raise PlanError(
                    "click_cached_dangerous_label_needs_confirmed_true")
            self._require_foreground_scope(eff_scope)
            self._require_mouse_up(verb)
            self._require_modifier_up(verb)
            self._activity_guard(plan, verb)  # cycle 685 pre-delivery
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            b.click(el["x"], el["y"])
            return {"clicked": el["text"][:80]}
        elif verb == "click_text":
            self._require_foreground_scope(s.get("scope", scope))
            if "expect_text" in s:
                # Cycle 688: opt-in window identity, enforced (was
                # silently ignored pre-688, proven click under an
                # absent expect_text). Refusal, never skippable.
                self._expect(s["expect_text"], s.get("scope", scope), limit)
            # Cycle 686 + council 3/3: substring recall clicked
            # negated/derived labels ("save"->"Do not save",
            # "saved"->"Unsaved changes", proven) -- the identity
            # predicate every sibling click path enforces was missing
            # here. Identity/polarity filtering runs BEFORE ambiguity
            # counting (first=true selects among identity-valid
            # candidates only, never waives identity; confirmed=true
            # waives the dangerous label only, never identity), so
            # all substring candidates within the scan limit are
            # collected. No eligible candidate: negated beats
            # mismatch beats not-found, so recovery is named.
            els = b.find_text_elements(s.get("scope", scope), s["text"],
                                       limit, max_matches=max(limit, 2))
            if not els:
                raise PlanError("click_text_not_found", category="probe")
            eligible, refusals = [], []
            for e in els:
                err = self._label_identity(s["text"], e["text"])
                if err:
                    refusals.append(err)
                else:
                    eligible.append(e)
            if not eligible:
                raise PlanError("click_text_negated_label"
                                if "negated_label" in refusals
                                else "click_text_label_mismatch")
            if len(eligible) > 1 and s.get("first") is not True:
                raise PlanError("click_text_ambiguous")
            if len(eligible) > 1:
                # Council 695: first=true waives ambiguity, but an
                # exact raw-label match outranks a folded-only one
                # (123 vs ١٢٣ both eligible after digit folding --
                # scan order must not pick the folded twin).
                exact = [e for e in eligible
                         if _visible(e["text"]) == _visible(s["text"])]
                if exact:
                    eligible = exact
            # Council 673: the matched element's label is the
            # evidence; identity refusals above precede this gate so
            # "Do not delete" + confirmed still refuses.
            if s.get("confirmed") is not True and \
                    CdpRoute._dangerous_label(eligible[0]["text"]):
                raise PlanError("click_text_dangerous_label_needs_confirmed_true")
            self._require_foreground_scope(s.get("scope", scope))
            self._require_mouse_up(verb)
            self._require_modifier_up(verb)
            self._activity_guard(plan, verb)  # cycle 685 pre-delivery
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            b.click(eligible[0]["x"], eligible[0]["y"])
            return {"clicked": eligible[0]["text"][:80]}
        elif verb == "type_paste":
            eff_scope = s.get("scope", scope)
            self._require_foreground_scope(eff_scope)
            # Cycle 675+682: destination identity re-verified
            # immediately before EVERY paste (fail-closed: unreadable
            # scope raises in _expect, never passes blind; refusal
            # happens before the clipboard is touched), mirroring
            # key Enter / send.
            self._expect(s["expect_text"], eff_scope, limit)
            self._require_foreground_scope(eff_scope)
            self._require_mouse_up(verb)
            self._require_modifier_up(verb)
            self._activity_guard(plan, verb)  # 685: before clipboard
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            b.type_paste(s["text"])
        elif verb == "key":
            self._require_foreground_scope(s.get("scope", scope))
            if s["vk"] in EXPECT_VK:
                # Cycle 661: step scope honoured (was plan scope) -- an
                # Enter naming another window verified expect_text in the
                # foreground and could send there (proven for send).
                self._expect(s["expect_text"], s.get("scope", scope), limit)
            self._require_foreground_scope(s.get("scope", scope))
            self._require_mouse_up(verb)
            self._require_modifier_up(verb)  # council 683/684
            self._activity_guard(plan, verb)  # cycle 685 pre-delivery
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            b.key(s["vk"])
        elif verb == "wait_for_text":
            deadline = self.clock() + min(float(s.get("timeout_s", 30)), WAIT_MAX_S)
            # Cycle 659: same hole -- timeout_s=2 inside deadline_s=1
            # waited the full 2s (proven); a 120s wait could overrun a
            # 1s plan deadline by 119s. The plan deadline caps the wait.
            capped_by_plan = (self._plan_deadline is not None
                              and self._plan_deadline < deadline)
            if capped_by_plan:
                deadline = self._plan_deadline
            while True:
                self._raise_if_stop()
                if self.cancel_event.is_set():
                    raise PlanError("cancelled")
                # Cycle 643: a foreground-title match is itself proof the
                # text is present (texts() includes the window title), so
                # check it cheaply via Win32 before a full UIA descendant
                # scan. Gate open+input tasks wait on the app title; this
                # skips the scan without weakening the wait's semantics.
                # Non-title text still falls through to the full scan.
                # Cycle 655: texts()/contains_text() truncate every line
                # to 160 chars, so the shortcut must search only the
                # first 160 of the title -- searching the full title let
                # wait_for_text pass on a needle past (or straddling)
                # char 160 that no snapshot shows and assert_text then
                # rejects (proven both). Fail closed to the full scan.
                if s.get("scope", scope) == "foreground":
                    title_fn = getattr(b, "_foreground_title", None)
                    if title_fn is not None and _text_identity(
                            s["text"], (title_fn() or "")[:160]):
                        break
                if self._identity_present(s["text"],
                                          s.get("scope", scope), limit):
                    break
                remaining = deadline - self.clock()
                if remaining <= 0:
                    if capped_by_plan:
                        raise PlanError("plan_deadline_exceeded")
                    raise PlanError("wait_for_text_timeout",
                                    category="probe")
                # Cycle 657: poll_s has no upper bound in validation, so
                # the sleep overshot the wait's own deadline (proven:
                # timeout_s=0.2, poll_s=2 took 2.0s) and ignored cancel.
                # Cap the nap at the remaining time and wake on cancel;
                # the loop head then raises timeout/cancelled promptly.
                poll = float(s.get("poll_s", 0.05))
                if not math.isfinite(poll):  # cycle 658 defense in depth
                    poll = 0.05
                self.cancel_event.wait(min(max(poll, 0.05), remaining))
        elif verb == "assert_text":
            self._expect(s["text"], s.get("scope", scope), limit,
                         category="probe")
        elif verb == "assert_absent":
            lines, truncated = b.texts_ex(s.get("scope", scope), limit)
            # Cycle 761 council 2-1 (FP dissent parked): chunked
            # deadline/cancel inside the proven hog scan only
            # (0.59s/300 lines triple predicate); _identity_present
            # stays unchunked -- it also runs pre-Enter after paste
            # in send, where a generic refusal would hide the
            # pasted-not-sent state. Fetch itself is uninterruptible.
            self._check_deadline_cancel()
            # Council 693: a 160-char line may be cut mid-needle --
            # absence past the cut is unproven, refuse like count
            # truncation rather than pass blind.
            if truncated or any(len(t) >= 160 for t in lines):
                raise PlanError("assert_absent_truncated_scan")
            # Cycle 689: one needle semantics. Council 693:
            # assert_absent is the safety probe -- fail on identity
            # OR morphological presence, ignoring negation
            # ("Do not save"/"Unsaved"/"SAVE" all fail absent
            # "save"); never both-pass with assert_text.
            # Cycle 730: raw substring leg replaced by
            # _absent_morph_contains (format/information
            # false-abort proven; council 2-1, C dissent).
            for _i, t in enumerate(lines):
                if _i and _i % 32 == 0:
                    self._check_deadline_cancel()
                if _text_identity(s["text"], t) \
                        or _absent_identity(s["text"], t) \
                        or _absent_morph_contains(s["text"], t):
                    raise PlanError("assert_absent_failed",
                                    category="probe")
        elif verb == "snapshot_text":
            lines = b.texts(s.get("scope", scope), limit)
            self._raise_if_stop_or_cancel()  # 763: withhold post-STOP
            return {"lines": lines}
        elif verb == "snapshot_elements":
            elements = b.elements(s.get("scope", scope), limit)
            self._raise_if_stop_or_cancel()
            return {"elements": elements}
        elif verb == "open_app":
            self._require_mouse_up(verb)
            self._activity_guard(plan, verb)  # cycle 685 pre-delivery
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            b.launch(s["app"])
        elif verb == "close_app":
            self._require_mouse_up(verb)
            self._activity_guard(plan, verb)  # cycle 685 pre-delivery
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            b.close(s["app"], s["expect_title"])
        elif verb == "read_window":
            lines = b.read_app(s["app"], limit)
            self._raise_if_stop_or_cancel()
            return {"lines": lines}
        elif verb == "cdp_health":
            return self.cdp.health()
        elif verb == "cdp_page_text":
            lines = [self.cdp.page_text(s["expect_url"])]
            self._raise_if_stop_or_cancel()
            return {"lines": lines}
        elif verb == "cdp_click":
            # Cycle 671: verify+act bind to one resolved target inside
            # click_selector; separate expect_url/click evals could hit
            # different tabs.
            self._require_mouse_up(verb)
            self._activity_guard(plan, verb)  # cycle 685 pre-delivery
            # 763 residual: CDP resolve+act inside one eval; this
            # check closes the pre-call window only (parked callback).
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            return {"result": self.cdp.click_selector(
                s["selector"], s["expect_url"],
                confirmed=s.get("confirmed") is True)}
        elif verb == "cdp_type":
            self._require_mouse_up(verb)
            self._activity_guard(plan, verb)  # cycle 685 pre-delivery
            self._check_deadline_cancel()  # cycle 763: last, pre-delivery
            return {"result": self.cdp.type_selector(
                s["selector"], s["text"], s["expect_url"],
                confirmed=s.get("confirmed") is True)}
        elif verb == "ocr_text":
            lines = b.ocr(s.get("scope", scope))
            self._raise_if_stop_or_cancel()
            return {"lines": lines}
        elif verb == "if_text":
            eff_scope = s.get("scope", scope)
            present = self._identity_present(s["text"], eff_scope, limit)
            branch = s.get("then", []) if present else s.get("else", [])
            done = []
            for ss in branch:
                # Cycle 662: branch steps inherited the PLAN scope, not
                # the if_text step scope -- an if_text naming "Settings"
                # ran its branch assert/snapshot in the foreground
                # (proven: foreground-only text passed, Settings-only
                # text failed). A sub-step's own scope still overrides.
                done.append(self.run_step(ss, plan, eff_scope, limit))
            return {"branch": "then" if present else "else", "sub_steps": len(done)}
        elif verb == "read_file":
            p = self._scoped_path(s["name"])
            # Cycle 738 + council 3/3: plain open() on a FIFO/device
            # blocks forever -- deadline is only checked between
            # steps (proven hang). Pre-stat rejects non-regular
            # (incl. symlink-to-FIFO) before touching; O_NONBLOCK +
            # fstat on the handle closes the swap race; raw OSError
            # maps to PlanError codes. Runtime check is
            # authoritative; validation stays lexical.
            try:
                st = os.stat(p)
            except FileNotFoundError:
                raise PlanError("path_not_found")
            except OSError:
                raise PlanError("path_unreadable")
            if not stat.S_ISREG(st.st_mode):
                raise PlanError("path_not_regular_file")
            try:
                fd = os.open(p, os.O_RDONLY
                             | getattr(os, "O_NONBLOCK", 0)
                             | getattr(os, "O_BINARY", 0))
            except FileNotFoundError:
                raise PlanError("path_not_found")
            except OSError:
                raise PlanError("path_unreadable")
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise PlanError("path_not_regular_file")
                # Cycle 739 + council 3/3 adopt-narrowed: silent
                # truncation lied (25000 chars -> 20000, no flag,
                # proven). Chunked read from the SAME fd (738 fence
                # kept), strict incremental UTF-8, MAX_TEXT+1
                # sentinel, deadline/cancel between chunks, no
                # partial payload on error. Invalid UTF-8 inside
                # the examined prefix errors; past the cap it is
                # unknown, reported only via truncated=true.
                self._check_deadline_cancel()
                decoder = codecs.getincrementaldecoder("utf-8")()
                parts, total, truncated = [], 0, False
                while True:
                    chunk = os.read(fd, 8192)
                    if not chunk:
                        try:
                            tail = decoder.decode(b"", final=True)
                        except UnicodeDecodeError:
                            if total >= MAX_TEXT:
                                truncated = True
                                break
                            raise
                        if tail:
                            parts.append(tail)
                            total += len(tail)
                            truncated = total > MAX_TEXT
                        break
                    try:
                        text = decoder.decode(chunk)
                    except UnicodeDecodeError as e:
                        # Invalid byte past the cap is unknown, not
                        # an error; inside the prefix it errors.
                        # Cycle 740 + council 3/3 adopt-narrowed:
                        # exactly-at-cap invalid byte errored (>
                        # instead of >=) and chunk[:e.start]
                        # miscounted split multibyte chars, since
                        # e.start indexes the decoder's buffered
                        # bytes + chunk (e.object), proven:
                        # 20000A+0xFF and 19999A+é+0xFF raised
                        # path_not_utf8 while incomplete-at-EOF at
                        # cap returned truncated. Strict prefix
                        # decode, fail-closed on any surprise;
                        # truncated=true proves only the returned
                        # prefix is UTF-8, suffix validity unknown.
                        try:
                            prefix = e.object[:e.start].decode("utf-8")
                        except UnicodeDecodeError:
                            raise PlanError("path_not_utf8")
                        if total + len(prefix) >= MAX_TEXT:
                            parts.append(
                                prefix[:MAX_TEXT - total])
                            truncated = True
                            break
                        raise
                    parts.append(text)
                    total += len(text)
                    if total > MAX_TEXT:
                        truncated = True
                        break
                    if total == MAX_TEXT and os.read(fd, 1):
                        truncated = True
                        break
                    self._check_deadline_cancel()
                self._check_deadline_cancel()
                content = "".join(parts)[:MAX_TEXT]
                return {"content": content, "truncated": truncated}
            except UnicodeDecodeError:
                raise PlanError("path_not_utf8")
            except OSError:
                raise PlanError("path_unreadable")
            finally:
                if fd is not None:
                    os.close(fd)
        elif verb == "list_dir":
            p = self._scoped_path(s["name"])
            try:
                st = os.stat(p)
            except FileNotFoundError:
                raise PlanError("path_not_found")
            except OSError:
                raise PlanError("path_unreadable")
            if not stat.S_ISDIR(st.st_mode):
                raise PlanError("path_not_directory")
            # Cycle 737: denied/quarantine names are not enumerated
            # (filter before the 200 cap so they neither leak nor
            # eat slots); quarantine presence stays visible to the
            # operator via audit + health state_degraded.
            # Cycle 739 + council 3/3: silent 200-cap truncation
            # lied and listdir loaded unbounded (proven). scandir
            # iterator, deadline/cancel every 1000, hard scan
            # ceiling counting ALL entries (denied included) with
            # a generic explicit error past it -- never a partial
            # arbitrary subset (C dissent adopted); under the
            # ceiling the deterministic sorted-first-200 contract
            # is unchanged, now with truncated + visible total.
            self._check_deadline_cancel()
            entries = []
            try:
                with os.scandir(p) as it:
                    for entry in it:
                        entries.append(entry.name)
                        if len(entries) > MAX_DIR_SCAN:
                            raise PlanError("path_too_large")
                        if len(entries) % 1000 == 0:
                            self._check_deadline_cancel()
            except PlanError:
                raise
            except OSError:
                raise PlanError("path_unreadable")
            self._check_deadline_cancel()
            visible = sorted(
                e for e in entries
                if not Executor._denied_name(e)
                and not Executor._reserved_component(e))
            return {"entries": visible[:200],
                    "truncated": len(visible) > 200,
                    "total_visible": len(visible)}
        elif verb in ("send", "submit"):
            # Cycle 661: step scope honoured for every check (was plan
            # scope): expect_text present only in the foreground let a
            # send naming scope "Settings" paste+Enter anyway (proven).
            eff_scope = s.get("scope", scope)
            self._require_foreground_scope(eff_scope)
            self._expect(s["expect_text"], eff_scope, limit)  # before paste
            # Council 693: post-paste _expect could be satisfied by
            # the pasted payload itself if focus moved -- require a
            # pre-paste identity line to still be present after.
            pre_lines = self._identity_lines(s["expect_text"],
                                             eff_scope, limit)
            self._require_foreground_scope(eff_scope)  # focus may move in scan
            self._require_mouse_up(verb)
            self._require_modifier_up(verb)  # before clipboard/paste
            self._activity_guard(plan, verb)  # 685: before clipboard
            self._check_deadline_cancel()  # 753/763: before paste
            b.type_paste(s["text"], restore=False)
            self._expect(s["expect_text"], eff_scope, limit)  # before Enter
            if pre_lines and not (pre_lines & self._identity_lines(
                    s["expect_text"], eff_scope, limit)):
                raise PlanError("expect_text_mismatch")
            if s.get("verify_payload", True) is not False:
                chunk = s["text"][:40]
                if chunk and not b.contains_text(eff_scope, chunk, limit):
                    raise PlanError("send_payload_not_visible")
            self._require_foreground_scope(eff_scope)  # last check pre-Enter
            self._require_mouse_up(verb)  # drag may start during verify
            self._require_modifier_up(verb, after_paste=True)
            self._activity_guard(plan, verb, after_paste=True)  # 685
            # 763: last check before Enter, partial-state naming
            self._check_deadline_cancel(after_paste=verb)
            b.key(0x0D)
            if hasattr(b, "sent"):
                b.sent.append(s["text"])
        return {}

    @staticmethod
    def _plan_id_audit(plan_id):
        # Cycle 758 (council 757): pre-validation audit records
        # (busy/validate) must not echo an overlong/non-string id
        # verbatim -- shape only. Valid ids echo as before.
        if plan_id is None or (isinstance(plan_id, str)
                               and len(plan_id) <= MAX_PLAN_ID):
            return plan_id
        return {"invalid_plan_id_type": type(plan_id).__name__,
                "len": len(plan_id) if hasattr(plan_id, "__len__") else None}

    # ---- whole plan
    def run_plan(self, plan):
        if not self.plan_lock.acquire(blocking=False):
            self.audit({"plan_id": self._plan_id_audit(
                            plan.get("plan_id") if isinstance(plan, dict) else None),
                        "ok": False, "error": "executor_busy"})
            return {"ok": False, "error": "executor_busy", "steps": [],
                    "total_ms": 0, "diff": [], "version": VERSION}
        try:
            return self._run_plan_locked(plan)
        finally:
            # Cycle 761 council: _plan_deadline was never cleared;
            # now that run_step enforces it at every boundary, a
            # stale past deadline must not false-refuse later work.
            # Busy path above correctly leaves the running plan's
            # deadline untouched.
            self._plan_deadline = None
            self.plan_lock.release()

    def _run_plan_locked(self, plan):
        self._stop_seen_in_run = False  # cycle 754: per-run latch
        t0 = time.time()
        with self._cancel_lock:
            cancel_gen_at_start = self._cancel_gen
        plan_id = plan.get("plan_id") if isinstance(plan, dict) else None
        try:
            steps = self.validate(plan)
        except PlanError as e:
            self.audit({"plan_id": self._plan_id_audit(plan_id),
                        "ok": False, "error": str(e), "stage": "validate"})
            return {"ok": False, "error": _sanitize_error(e), "steps": [],
                    "total_ms": 0, "diff": [], "version": VERSION}
        except Exception:
            e = PlanError("validation_error")
            self.audit({"plan_id": self._plan_id_audit(plan_id),
                        "ok": False, "error": str(e), "stage": "validate"})
            return {"ok": False, "error": "validation_error", "steps": [],
                    "total_ms": 0, "diff": [], "version": VERSION}
        if plan.get("dry_run") is True:
            # Cycle 753 council: dry-run stays available for
            # diagnosis while latched, but never false-green.
            return {"ok": True, "dry_run": True, "steps_validated": len(steps),
                    "verbs": [s["verb"] for s in steps], "total_ms": 0,
                    "diff": [], "version": VERSION,
                    "stop_flag": self._stop_flag()}
        # Cycle 753: latched STOP refuses BEFORE plan_started and
        # the plan_id claim, so the same plan_id is retryable after
        # operator removal (deliberate resubmission only -- the
        # client never auto-retries a plan). Refusal outranks
        # audit: a failed audit write never flips this to proceed.
        # Repeated refusals are counted, not one audit line each
        # (retry refill must not rotate away incident evidence);
        # the first refusal of an episode is audited.
        if self._stop_flag():
            self._stop_refusals += 1
            if self._stop_refusals == 1:
                self.audit({"plan_id": plan_id, "ok": False,
                            "error": "stop_flag_present",
                            "stage": "before_steps"})
            return {"ok": False, "error": "stop_flag_present",
                    "steps": [], "total_ms": 0, "diff": [],
                    "version": VERSION, "stop_flag": True}
        self._stop_refusals = 0
        # Cycle 743 gate: every non-dry-run plan (read-only too --
        # reads expose screen/file content, verb classes drift)
        # must land its plan_started record first. Failure refuses
        # BEFORE the plan_id claim, so the same plan_id is retryable
        # once the operator fixes the audit path; nothing executed.
        # No text hashes here (dictionary-reversible, council C).
        if not self.audit({"event": "plan_started", "plan_id": plan_id,
                           "verbs": [s["verb"] for s in steps]},
                          clears_degraded=True):
            return {"ok": False, "error": "audit_unavailable",
                    "steps": [], "total_ms": 0, "diff": [],
                    "version": VERSION}
        if self._ledger_corrupt and plan_id:
            # Council 669: replay ledger was corrupt at startup and is
            # quarantined; plan_id (non-idempotent) plans refuse until
            # repaired/explicitly reset. Read-only no-plan_id plans run.
            self.audit({"plan_id": plan_id, "ok": False,
                        "error": "ledger_corrupt", "stage": "before_steps"})
            return {"ok": False, "error": "ledger_corrupt", "steps": [],
                    "total_ms": 0, "diff": [], "version": VERSION}
        if plan_id:
            if plan_id in self.executed:
                self.audit({"plan_id": plan_id, "ok": False, "error": "duplicate_plan_id"})
                return {"ok": False, "error": "duplicate_plan_id", "steps": [],
                        "total_ms": 0, "diff": [], "version": VERSION}
            # Claim BEFORE execution: crash mid-plan cannot replay.
            # Cycle 756: claim+prune on a deep copy, save, commit
            # only on success (plan_lock serializes run_plan, so no
            # lost-update race). Save failure = ledger_unavailable,
            # zero steps, no in-memory claim, retryable after the
            # operator fixes the disk -- never a stuck 'started'.
            # The claim save doubles as the degraded-latch probe:
            # its whole-snapshot write flushes any retained done
            # record, and failure refuses the new plan (council
            # A/C: degraded must block, not just flag).
            claimed = copy.deepcopy(self.executed)
            claimed[plan_id] = {"ts": self.clock(), "status": "started"}
            if len(claimed) > 1000:  # prune oldest finished
                # Cycle 669: entries missing "ts" (older/hand-edited
                # state) raised KeyError out of run_plan here, after
                # the claim -- HTTP 500, plan stuck "started". A
                # malformed entry sorts oldest; its mere presence
                # still blocks replay of that plan_id above.
                def _ts(k):
                    v = claimed[k]
                    ts = v.get("ts") if isinstance(v, dict) else None
                    return ts if isinstance(ts, (int, float)) \
                        and not isinstance(ts, bool) and math.isfinite(ts) else 0
                for k in sorted(claimed, key=_ts)[:200]:
                    if k == plan_id:
                        continue
                    v = claimed[k]
                    # Council 669: malformed (unknown-age) entries are
                    # replay evidence -- never pruned silently; only
                    # well-formed finished entries are pruned.
                    if isinstance(v, dict) and _ts(k) > 0 \
                            and v.get("status") != "started":
                        del claimed[k]
            if not self._save_ledger(claimed):
                self.audit({"plan_id": plan_id, "ok": False,
                            "error": "ledger_unavailable",
                            "stage": "claim", "steps_run": 0})
                return {"ok": False, "error": "ledger_unavailable",
                        "steps": [], "total_ms": 0, "diff": [],
                        "version": VERSION, "ledger_degraded": True}
            self.executed = claimed
        # Cycle 669: only clear a cancel that predates this plan. A
        # cancel that arrived during validation/claiming stops this
        # plan before any step (atomic check-and-clear vs cancel()).
        with self._cancel_lock:
            cancelled_during_start = self._cancel_gen != cancel_gen_at_start
            if not cancelled_during_start:
                self.cancel_event.clear()
        if cancelled_during_start:
            # cycle 755 council: cancel stays burned (targets this
            # plan; only the STOP latch is retryable)
            self._settle_claim(plan_id, "cancelled", 0,
                               "cancelled_during_start")
            self.audit({"plan_id": plan_id, "ok": False, "error": "cancelled",
                        "stage": "before_steps", "steps_run": 0,
                        "steps_total": len(steps),
                        "ms": round((time.time() - t0) * 1000)})
            return {"ok": False, "error": "cancelled", "stopped_at": 0,
                    "steps": [], "total_ms": round((time.time() - t0) * 1000),
                    "diff": [], "version": VERSION}
        scope = plan.get("scope", "foreground")
        limit = int(plan.get("limit", 80))
        observe = plan.get("observe", "none")
        deadline = self.clock() + float(plan.get("deadline_s", DEFAULT_DEADLINE_S))
        self._plan_deadline = deadline  # cycle 659: enforced inside waits
        # Cycle 656: the after snapshot below is guarded but this before
        # snapshot was not -- observe=diff with no foreground window raised
        # out of run_plan (HTTP 500), left the plan_id claimed "started"
        # forever, and ran no step. Fail structured instead: no step runs
        # without its before picture, plan marked failed, audit written.
        # Cycle 754 council: STOP may land after the pre-plan check
        # (validate/audit/claim window) -- recheck before the
        # baseline capture; present = no capture, no steps.
        if observe == "diff" and self._stop_flag():
            released = self._settle_claim(
                plan_id, "stop_flag", 0, "observe_before",
                capture_done=False)  # cycle 755: zero steps ran
            self.audit({"plan_id": plan_id, "ok": False,
                        "error": "stop_flag", "stage": "observe_before",
                        "steps_run": 0, "steps_total": len(steps),
                        "claim_released": released,
                        "ms": round((time.time() - t0) * 1000)})
            return {"ok": False, "error": "stop_flag", "stopped_at": 0,
                    "steps": [], "total_ms": round((time.time() - t0) * 1000),
                    "diff": [], "version": VERSION, "stop_flag": True,
                    "claim_released": released}
        try:
            before = self.backend.texts(scope, limit) if observe == "diff" else []
        except Exception as e:
            err = _sanitize_error(e)
            # Cycle 756: guarded settle -- save failure must not
            # mask the original error (proven OSError escaped);
            # burn stands in memory, latch carries the failure.
            if plan_id:
                self.executed[plan_id] = {"ts": self.clock(), "status": "failed"}
                self._save_ledger(self.executed)
            self.audit({"plan_id": plan_id, "ok": False, "error": err,
                        "stage": "observe_before", "steps_run": 0,
                        "steps_total": len(steps),
                        "ledger_degraded": self._ledger_degraded,
                        "ms": round((time.time() - t0) * 1000)})
            out = {"ok": False, "error": err, "stopped_at": None,
                   "steps": [], "total_ms": round((time.time() - t0) * 1000),
                   "diff": [], "version": VERSION}
            if self._ledger_degraded:
                out["ledger_degraded"] = True
            return out
        results, ok, err, stopped_at = [], True, None, None
        steps_attempted = 0  # cycle 755: run_step entries
        for i, s in enumerate(steps):
            if self._stop_flag():
                ok, err, stopped_at = False, "stop_flag", i
                break
            if self.cancel_event.is_set():
                ok, err, stopped_at = False, "cancelled", i
                break
            if self.clock() > deadline:
                ok, err, stopped_at = False, "plan_deadline_exceeded", i
                break
            ts = time.time()
            last = None
            retries = 0 if s["verb"] in NON_IDEMPOTENT else min(int(s.get("retry", 0) or 0), 3)
            for attempt in range(1 + retries):
                try:
                    steps_attempted += 1
                    extra = self.run_step(s, plan, scope, limit)
                    results.append({"verb": s["verb"], "ok": True,
                                    "ms": round((time.time() - ts) * 1000), **extra})
                    last = None
                    break
                except Exception as e:
                    last = e
                    # Cycle 753: stop/cancel/deadline are refusals,
                    # never step-retried (retrying stop_flag inside
                    # an idempotent verb would re-run past the latch).
                    if str(e) in ("stop_flag", "cancelled",
                                  "plan_deadline_exceeded") \
                            or str(e).endswith("_after_paste"):
                        break
                    # Cycle 656: backoff only before a retry that will
                    # actually run -- the final failed attempt slept 50ms
                    # (retries=0) for nothing on every failing step.
                    if attempt < retries and self.clock() > deadline:
                        # Cycle 659: a retry must not start past the plan
                        # deadline (the between-steps check never sees it).
                        last = PlanError("plan_deadline_exceeded")
                        break
                    if attempt < retries:
                        # Cycle 657: cancel during backoff must stop the
                        # retry, not just delay it -- plain sleep let the
                        # next attempt run after a cancel.
                        if self.cancel_event.wait(0.05 * (attempt + 1)):
                            last = PlanError("cancelled")
                            break
                        if self._stop_flag():
                            last = PlanError("stop_flag")
                            break
            if last is not None:
                rec = {"verb": s["verb"], "ok": False, "error": _sanitize_error(last),
                       "ms": round((time.time() - ts) * 1000)}
                # Cycle 687 + council 3/3: skip is a probe-only
                # allowlist, not a refusal denylist. The enumerative
                # non-skippable list that stood here grew verb by verb
                # (673/677/678/679/686) and still missed click_text
                # dangerous/ambiguous, scope_not_foreground, input
                # expect_text_mismatch and cache_miss -- all proven
                # skipped into ok=True with later steps running.
                # Category comes from the raise site; unknown/generic
                # errors have no probe category and abort (fail
                # closed). Designed probes stay skippable: assert_text
                # mismatch, assert_absent, wait_for_text timeout,
                # click_text_not_found (optional-dialog pattern).
                # Cache miss/expired abort (council 2-1): the cached
                # identity the plan relied on is absent; a genuinely
                # optional cached click needs its own explicit flag,
                # parked in the ready queue.
                if s.get("on_fail") == "skip" \
                        and s["verb"] not in DANGEROUS_VERBS \
                        and getattr(last, "category", None) == "probe":
                    # cycle 657/659: cancel/deadline never skip
                    rec["skipped"] = True
                    results.append(rec)
                else:
                    if s.get("on_fail") == "skip":
                        # Council 687: surface the authoring error --
                        # skip was requested on a refusal.
                        rec["refusal_skip_attempted"] = True
                    ok, err, stopped_at = False, _sanitize_error(last), i
                    results.append(rec)
                    break
        # Cycle 747 + council: observe diff/text is bulk disclosure
        # outside the verb gate -- proven returned after a mid-plan
        # audit swap. Pre-disclosure intent must land or the diff
        # is withheld (ok stays execution truth, audit_degraded
        # flagged); capture happens only after the intent.
        after, observe_withheld = [], False
        withheld_stop = False
        # Cycle 753 council: after an operator STOP, no observe
        # capture/disclosure and no failure screenshot -- the
        # operator said stop, screen content stays put.
        # Cycle 754 (proven): suppression keyed only on
        # err == "stop_flag", so STOP landing during the last
        # (successful) step still disclosed observe text, and
        # STOP during a failing step still captured the failure
        # screenshot. Council 3/3 adopt-narrowed: recheck the
        # flag at the disclosure boundary and again after
        # capture (discard if it landed during capture); the
        # in-run latch means removing the file mid-run does not
        # re-enable disclosure; ok stays execution truth (never
        # flipped -- a false failure invites non-idempotent
        # retry), stop_flag=True means completed-but-halted.
        # Residual race recorded: STOP after the final check but
        # before the caller consumes the result is not closable
        # without a stop-epoch; this narrows, not guarantees.
        if observe in ("diff", "text") and (
                err == "stop_flag" or self._stop_flag()
                or self._stop_seen_in_run):
            withheld_stop = True
            if not self.audit({"event": "disclosure_withheld_stop",
                               "observe": observe}):
                observe_withheld = True
        elif observe in ("diff", "text"):
            if self.audit({"event": "observe_intent",
                           "observe": observe}):
                try:
                    after = self.backend.texts(scope, limit)
                except Exception:
                    after = []
                if self._stop_flag() or self._stop_seen_in_run:
                    after = []  # landed during capture: discard
                    withheld_stop = True
                    if not self.audit(
                            {"event": "disclosure_discarded_stop",
                             "observe": observe}):
                        observe_withheld = True
            else:
                observe_withheld = True
        # Cycle 763 council condition: content captured by an
        # earlier disclosure step sits in results[]; STOP landing
        # in a later step must not ship it (754 observe parity).
        # Verb/ok truth stays; payload keys are stripped.
        if self._stop_seen_in_run or self._stop_flag():
            stripped = False
            for rec in results:
                for k in ("lines", "elements", "content", "entries"):
                    if k in rec:
                        del rec[k]
                        stripped = True
            if stripped:
                withheld_stop = True
        diff = [t for t in after if t not in before][-40:] if observe == "diff" else after[-40:]
        total_ms = round((time.time() - t0) * 1000)
        out = {"ok": ok, "error": err, "stopped_at": stopped_at, "steps": results,
               "total_ms": total_ms, "diff": diff, "version": VERSION}
        if observe_withheld:
            out["audit_degraded"] = True
        if withheld_stop:
            out["disclosure_withheld_stop"] = True
        # Same gate for the failure screenshot: intent before
        # capture, never write the image then decide (council).
        if not ok and plan.get("screenshot_on_failure") is True and (
                err == "stop_flag" or self._stop_flag()
                or self._stop_seen_in_run):
            # cycle 753/754: suppressed after STOP, see observe above
            out["disclosure_withheld_stop"] = True
            if not self.audit({"event": "disclosure_withheld_stop",
                               "observe": "screenshot"}):
                out["audit_degraded"] = True
        elif not ok and plan.get("screenshot_on_failure") is True \
                and not self.audit({"event": "screenshot_intent"}):
            out["audit_degraded"] = True
        elif not ok and plan.get("screenshot_on_failure") is True:
            # Cycle 748 + council 2-1 (Contrarian C-drop dissent
            # recorded; feature is opt-in, not automatic): the path
            # was predictable failure-<second>.png and PIL save(path)
            # followed a pre-planted symlink, overwriting its victim
            # (proven) -- the last unfenced path write after 742.
            # Executor creates the file (mkstemp unique/O_EXCL/0600)
            # and passes the open fd; backend never sees a path.
            # Zero bytes / exception / identity mismatch reports
            # nothing and never unlinks a path that is no longer
            # ours. Prune counts only regular non-link shots.
            fd = path = ident = None
            try:
                fd, path = tempfile.mkstemp(
                    dir=self.base,
                    prefix=f"failure-{int(time.time())}-", suffix=".png")
                with os.fdopen(fd, "wb") as fp:
                    fd = None
                    ident = os.fstat(fp.fileno())  # before capture:
                    # a raising backend must still leave cleanup able
                    # to prove the file is ours and unlink it
                    saved = self.backend.screenshot(fp)
                    fp.flush()
                    size = os.fstat(fp.fileno()).st_size
                lst = _state_lstat(path, single_link=True)
                if not saved or size == 0 or \
                        (lst.st_dev, lst.st_ino) != (ident.st_dev, ident.st_ino):
                    raise ValueError("screenshot_unusable")
                if self._stop_flag() or self._stop_seen_in_run:
                    # cycle 754: STOP landed during capture --
                    # discard (cleanup below unlinks only the
                    # identity-proven file), never report the path
                    raise ValueError("screenshot_withheld_stop")
                out["failure_screenshot"] = path
                shots = []
                for name in os.listdir(self.base):
                    if not (name.startswith("failure-")
                            and name.endswith(".png")):
                        continue
                    try:
                        st = _state_lstat(os.path.join(self.base, name))
                    except Exception:
                        continue  # planted link/irregular: not ours
                    shots.append((st.st_mtime_ns, name, st.st_size))
                # Cycle 762 + council 3/3 A-narrowed (748 parked
                # residual): planted regular failure-*.png with
                # future mtime sorted newest forever -- proven:
                # 5 planted at +365d made keep-5 keep-1-real,
                # each new shot pruned the previous real one.
                # mtime is forgeable, so a future claim earns
                # LOWEST retention: >wall now+300s (759 cache
                # precedent, sampled once) are first victims,
                # most-future first, but ONLY while count/byte
                # caps are exceeded (no unconditional sweep --
                # clock-jump-back legit shots die only under
                # cap pressure). Just-reported excluded from
                # candidates upfront (still counts). A failed
                # future removal leaves cap accounting (an
                # undeletable plant never evicts real evidence;
                # retried next prune). Normal phase oldest-first
                # break-on-error unchanged. Within-skew plants
                # still evict, self-healing in 5 minutes.
                shots.sort()
                total = sum(z for _, _, z in shots)
                future_after = time.time_ns() + 300_000_000_000
                pruned_future = 0
                while len(shots) > 5 or \
                        (total > MAX_SCREENSHOT_BYTES and len(shots) > 1):
                    cand = [sh for sh in shots
                            if os.path.join(self.base, sh[1]) != path]
                    if not cand:
                        break
                    fut = [sh for sh in cand if sh[0] > future_after]
                    victim = max(fut) if fut else cand[0]
                    shots.remove(victim)
                    try:
                        os.remove(os.path.join(self.base, victim[1]))
                        total -= victim[2]
                        if fut:
                            pruned_future += 1
                    except Exception:
                        if fut:
                            total -= victim[2]  # out of accounting
                            continue
                        break
                if pruned_future:
                    out["failure_screenshots_pruned_future"] = \
                        pruned_future
            except Exception:
                if self._stop_seen_in_run:
                    out["disclosure_withheld_stop"] = True
                # Evidence failure never obscures the plan error.
                if fd is not None:
                    try:
                        os.close(fd)
                    except Exception:
                        pass
                if path is not None:
                    try:
                        lst = _state_lstat(path, single_link=True)
                        if ident is not None and \
                                (lst.st_dev, lst.st_ino) == \
                                (ident.st_dev, ident.st_ino):
                            os.remove(path)
                    except Exception:
                        pass
        if self._stop_flag() or self._stop_seen_in_run:
            out["stop_flag"] = True  # cycle 754: completed-but-halted
        claim_released = False
        if plan_id and ok:
            # Cycle 756: done-save failure never flips ok (steps
            # landed; false failure invites non-idempotent retry)
            # and never escapes as 500 -- in-memory done stands
            # (same-process resubmit still duplicate), latch +
            # ledger_degraded carry it, terminal audit still runs.
            # Restart before a later successful save loses the
            # done record: parked residual, flag is the warning.
            self.executed[plan_id] = {"ts": self.clock(),
                                      "status": "done"}
            self._save_ledger(self.executed)
        elif plan_id:
            # cycle 755: STOP at loop boundary i=0 (zero run_step
            # entries) releases; anything attempted stays burned
            claim_released = self._settle_claim(
                plan_id, err, steps_attempted, "step_loop",
                capture_done=(observe == "diff"))
        if err == "stop_flag":
            out["claim_released"] = claim_released
        if self._ledger_degraded:
            out["ledger_degraded"] = True
        if not self.audit({"plan_id": plan_id, "ok": ok, "error": err, "stopped_at": stopped_at,
                    "steps_run": len(results), "steps_total": len(steps), "ms": total_ms,
                    "verbs": [s["verb"] for s in steps],
                    **({"claim_released": claim_released}
                       if err == "stop_flag" else {}),
                    **({"ledger_degraded": True}
                       if self._ledger_degraded else {}),
                    "text_len_buckets": [
                        _len_bucket(s["text"]) if s.get("text") is not None
                        else None for s in steps]}):
            # Steps already ran: ok stays execution truth (flipping
            # it invites a non-idempotent retry), but never present
            # the plan as cleanly audited; latch blocks next plans
            # until plan_started lands again (cycle 743 council).
            out["audit_degraded"] = True
        return out

    def cancel(self):
        with self._cancel_lock:
            self._cancel_gen += 1
            self.cancel_event.set()
        self.audit({"event": "cancel_requested"})
        return {"ok": True, "cancelled": True}


def _loads_plan(body):
    """Cycle 672 council: Python's json silently keeps the LAST
    duplicate key ({"dry_run":true,"dry_run":false} executes) and
    accepts NaN/Infinity literals. Both are refused at parse time,
    before authz-relevant fields can be smuggled past a reader."""
    def _no_dup(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate_key")
            obj[k] = v
        return obj
    def _no_const(name):
        raise ValueError("non_standard_number")
    return json.loads(body, object_pairs_hook=_no_dup,
                      parse_constant=_no_const)


# ------------------------------------------------------------------ HTTP daemon
class _HeaderTooLarge(Exception):
    pass


class _HeaderCountingReader:
    """Cycle 750 + council 3/3 adopt-narrowed: Python caps each header
    line at 64KiB and count at 100, so ~5.9MB of unauthenticated
    headers were parsed in full before rejection (proven). Count
    request-line + header bytes during readline, raise past
    MAX_HEADER_BYTES before returning the crossing chunk (returning
    b"" would fake the header terminator -- auth-first padding could
    then authenticate). Blank line ends the header phase; body read()
    passes through under MAX_BODY; a later readline re-arms counting
    for a next request on the same connection."""
    def __init__(self, raw):
        self._raw = raw
        self._count = 0
        self._in_headers = True
    def readline(self, size=-1):
        if not self._in_headers:
            self._count = 0
            self._in_headers = True
        limit = MAX_HEADER_BYTES - self._count + 1
        if size is not None and size >= 0:
            limit = min(size, limit)
        line = self._raw.readline(limit)
        self._count += len(line)
        if self._count > MAX_HEADER_BYTES:
            raise _HeaderTooLarge()
        if line in (b"\r\n", b"\n"):
            self._in_headers = False
        return line
    def read(self, size=-1):
        return self._raw.read(size)
    def read1(self, size=-1):
        return self._raw.read1(size)
    def readinto(self, b):
        return self._raw.readinto(b)
    def close(self):
        return self._raw.close()
    def __getattr__(self, name):
        return getattr(self.__dict__["_raw"], name)


def _token(base):
    # Cycle 666: an existing but empty/short token.txt (crash during
    # rotate/write, truncated copy) was returned as-is -- with an empty
    # file the accepted credential became literally "Bearer " and any
    # local caller authenticated (proven: GET 200). A token shorter
    # than 32 chars is not a token: regenerate and overwrite it. The
    # base dir is also created here -- make_server calls _token before
    # Executor, so a first run with no base dir crashed on write.
    os.makedirs(base, exist_ok=True)
    path = os.path.join(base, "token.txt")
    if os.path.exists(path):
        # Cycle 741 + council: unbounded read returned an 8M-char
        # "token" as-is (proven). Bounded binary read; oversize or
        # non-UTF-8 regenerates like a short token -- never
        # truncate-and-accept an attacker-chosen prefix.
        try:
            raw = _read_state_bytes(path, MAX_TOKEN_BYTES,
                                    single_link=True)
            existing = raw.decode("utf-8").strip() \
                if len(raw) <= MAX_TOKEN_BYTES else ""
        except Exception:
            existing = ""
        if len(existing) >= 32:
            return existing
    tok = secrets.token_hex(32)
    if os.path.lexists(path):
        # Cycle 742: regeneration over an existing file/link is loud,
        # never a silent credential swap.
        print("TOKEN REGENERATED: existing token.txt refused/short",
              file=sys.stderr)
    _atomic_write_text(path, tok)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    return tok


def rotate_token(base):
    """Rotation: stop executor, delete token.txt, restart; new token generated.
    Update BIMO_EXECUTOR_TOKEN on the client side from the PC file. Never chat it."""
    path = os.path.join(base, "token.txt")
    if os.path.exists(path):
        os.remove(path)
    return _token(base)


def make_server(base=None, port=PORT, backend=None, cdp=None):
    base = base or os.path.join(os.path.expanduser("~"), "Documents", "BIMO", "executor")
    token = _token(base)
    ex = Executor(backend or WindowsBackend(), base, cdp=cdp)

    class H(BaseHTTPRequestHandler):
        # Cycle 749 + council adopt-narrowed; connection cap added
        # cycle 751 together with the retrying /cancel client (749
        # rejected cap alone: emergency-stop denial).
        # Proven before: timeout=None and uncapped -- 30 unauthenticated
        # partial-header connections held 30 threads indefinitely.
        # A per-recv timeout alone is drip-reset forever, so a timer
        # shuts the socket down at a TOTAL read deadline (headers+body)
        # unless disarmed once the request is fully read; execution
        # (minutes, no socket IO) and the response send are outside it.
        # timeout=30 is the per-operation floor: send-stall bound.
        timeout = 30
        def log_message(self, *a):
            pass
        def setup(self):
            super().setup()
            self.rfile = _HeaderCountingReader(self.rfile)
            self._read_done = False
            self._read_lock = threading.Lock()
            self._read_timer = threading.Timer(READ_DEADLINE_S,
                                               self._expire_read)
            self._read_timer.daemon = True
            self._read_timer.start()
        def handle_one_request(self):
            try:
                super().handle_one_request()
            except _HeaderTooLarge:
                # 431 once, never drain the rest (draining reintroduces
                # the pre-auth cost the cap exists to remove).
                self.close_connection = True
                try:
                    self._send(431, {"ok": False,
                                     "error": "headers_too_large"})
                except OSError:
                    pass
        def _expire_read(self):
            with self._read_lock:
                if self._read_done:
                    return
                self._read_done = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        def _disarm_read_deadline(self):
            with self._read_lock:
                self._read_done = True
            self._read_timer.cancel()

        def _auth(self):
            # Cycle 667: compare_digest on str raises TypeError for
            # non-ASCII input, so an Authorization header with latin-1
            # bytes crashed the handler thread -- connection dropped,
            # no 401, no audit. Compare UTF-8 bytes instead.
            given = self.headers.get("Authorization", "")
            return secrets.compare_digest(
                given.encode("utf-8", "surrogateescape"),
                f"Bearer {token}".encode())

        def _send(self, code, obj):
            self._disarm_read_deadline()  # response phase: stall timeout only
            data = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.close_connection = True  # one request per connection
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._disarm_read_deadline()  # headers read, no body
            if not self._auth():
                return self._send(401, {"ok": False, "error": "unauthorized"})
            self._send(200, {"ok": True, "service": "bimo-executor",
                             "version": VERSION, "port": port, "bind": "127.0.0.1",
                             "state_degraded": ex._ledger_corrupt or ex._audit_degraded or ex._ledger_degraded,
                             "ledger_degraded": ex._ledger_degraded,
                             "cache_degraded": ex._cache_degraded,
                             "stop_flag": ex._stop_flag(),
                             "stop_flag_stat_error": ex._stop_stat_error,
                             "stop_refusals": ex._stop_refusals,
                             "stop_releases": ex._stop_releases,
                             "stop_file": ex.stop_file,
                             "rejected_connections": self.server.rejected_connections})

        def do_POST(self):
            if not self._auth():
                return self._send(401, {"ok": False, "error": "unauthorized"})
            # Cycle 668: routing was "exact /cancel, else run the plan",
            # so POST /cancel?reason=stop and any typo path EXECUTED the
            # body as a plan (proven: click landed). Route on the path
            # component only: "/" runs a plan, "/cancel" cancels (no
            # body required -- an emergency stop must not need valid
            # JSON), anything else is a 404 and runs nothing.
            route = self.path.split("?", 1)[0]
            if route == "/cancel":
                self._disarm_read_deadline()  # no body needed
                return self._send(200, ex.cancel())
            if route != "/":
                ex.audit({"ok": False, "error": "unknown_path", "stage": "http"})
                return self._send(404, {"ok": False, "error": "unknown_path"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY:
                ex.audit({"ok": False, "error": "bad_body_size", "stage": "http"})
                return self._send(400, {"ok": False, "error": "bad_body_size"})
            try:
                body = self.rfile.read(length)
                self._disarm_read_deadline()  # request fully read
                plan = _loads_plan(body)
            except Exception:
                ex.audit({"ok": False, "error": "bad_json", "stage": "http"})
                return self._send(400, {"ok": False, "error": "bad_json"})
            try:
                self._send(200, ex.run_plan(plan))
            except Exception:
                ex.audit({"ok": False, "error": "internal_error", "stage": "http"})
                self._send(500, {"ok": False, "error": "internal_error"})

    ex.audit({"event": "executor_start", "bind": "127.0.0.1", "port": port,
              "version": VERSION, "stop_flag": ex._stop_flag(),
              "stop_file": ex.stop_file})
    class S(ThreadingHTTPServer):
        daemon_threads = True
        block_on_close = False
        request_queue_size = 64
        # Cycle 751 + council 3/3 adopt-narrowed (749/750 parked cap
        # + retrying /cancel client, shipped together): connections
        # were uncapped -- 60 unauthenticated partial-header sockets
        # held +120 threads (handler+timer), proven; churn converts
        # the read deadline into unbounded thread/FD growth. Cap is
        # acquired non-blocking in the accept loop BEFORE thread
        # spawn; excess sockets close immediately (a 503 write could
        # block accepts on a non-reading peer). Release exactly once
        # in the worker finally, and on spawn failure. Honest limit
        # (council): bounds resource exhaustion; does NOT guarantee
        # /cancel under sustained refill -- that needs an out-of-band
        # stop path, parked. Rejections counted, never logged per
        # connection (log flood would replace thread flood).
        def __init__(self, *a, **kw):
            self._conn_sem = threading.BoundedSemaphore(MAX_CONNECTIONS)
            self.rejected_connections = 0
            super().__init__(*a, **kw)
        def process_request(self, request, client_address):
            if not self._conn_sem.acquire(blocking=False):
                self.rejected_connections += 1
                try:
                    request.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                request.close()
                return
            try:
                super().process_request(request, client_address)
            except Exception:
                # Thread spawn failed: worker finally never runs.
                self._conn_sem.release()
                try:
                    self.shutdown_request(request)
                except Exception:
                    pass
        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._conn_sem.release()
        def handle_error(self, request, client_address):
            # Timed-out/reset held connections are expected under the
            # read deadline; never traceback-spam for them.
            if not isinstance(sys.exc_info()[1], OSError):
                super().handle_error(request, client_address)
    return S(("127.0.0.1", port), H), ex


def serve(base=None, port=PORT, backend=None, cdp=None):
    server, _ = make_server(base, port, backend, cdp)
    server.serve_forever()


if __name__ == "__main__":
    serve(port=int(os.environ.get("BIMO_EXECUTOR_PORT", PORT)))
