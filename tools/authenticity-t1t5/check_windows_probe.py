#!/usr/bin/env python3
"""Independent re-derivation of the Windows ACL/pipe probe (council 227
idea I2 + council 229 idea F6, cycle 405).
CLAIM CEILING (council 234): the token fingerprint proves SAME
LINEAGE + PRIVILEGES STRIPPED only. The trustlevel child is elevated,
is_restricted=False, same integrity/groups as parent (observed run15).
It is NOT restricted-token, non-elevation, or confinement evidence,
and no cell/enablement step may cite it as such. The probe runs on
windows-latest in ci-dry: journal ACL refuses a restricted-token write,
positive control and no-ACL mutant writes succeed, named-pipe client
identity is extracted, and a first-instance pipe creation refuses a
squatted name. This is a PROBE: cells_claimed must stay empty; T1b/T1d/
T1e remain pending and nothing here is device evidence. Test tool only.
Execution disabled, shadow frozen.
"""
import copy, hashlib, json, re, sys

MANIFEST_PIN = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
CARDS_PIN = "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe"
HEX32 = lambda v: isinstance(v, str) and len(v) == 32 and \
    all(c in "0123456789abcdef" for c in v)
HEX64 = lambda v: isinstance(v, str) and len(v) == 64 and \
    all(c in "0123456789abcdef" for c in v)
SQUAT_ERRORS = {"ERROR_ACCESS_DENIED"}
# Council 242 (cycle 420): same-user attacker recorded separately and
# the claim is explicitly downgraded to the bound child only.
CLAIM_SCOPE = ("naive-write-refusal-only; owner-reacl-and-bound-"
               "tamper-recorded; same-user-attacker-recorded-claim-"
               "downgraded-to-bound-child-only")
DENY_PHASES = ("initial", "after_owner_reacl", "after_reset",
               "after_bound", "final")  # council 230: PIPE_BUSY is the maxInstances confound, not flag evidence
# Council 231 idea M8 (cycle 406): an enabled bypass privilege in the
# restricted token would invalidate the ACL-denial evidence (backup/
# restore/take-ownership/debug read past DACLs), so the dump is checked,
# not just recorded. Disabled presence is fine; enabled is not.
BYPASS_PRIVILEGES = {"SeBackupPrivilege", "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege", "SeDebugPrivilege",
    "SeLoadDriverPrivilege", "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege", "SeTcbPrivilege",
    "SeCreateTokenPrivilege", "SeSecurityPrivilege"}

def _bool(v):
    return type(v) is bool

# Council 233 idea I4 (cycle 407): structured GetTokenInformation
# fingerprint of BOTH tokens (restricted child + parent): user/groups/
# restricted SIDs/integrity/privileges/elevation. Account SIDs
# (S-1-5-21-*) arrive hashed by the probe (privacy: raw account SIDs
# never enter evidence); well-known SIDs stay readable. The checker
# re-derives: same user both sides, child integrity never above
# parent, and the structured child privilege set must exactly match
# the whoami /priv dump (two independent reads of the same token).
INTEGRITY_RIDS = {0, 4096, 8192, 8448, 12288, 16384, 20480, 28672}
# Council 235 ideas O2/O1 (cycle 409): each fingerprint side also binds
# process identity (pid + creation UTC) and logon session (session_id
# + per-run-key HMAC of the token AuthenticationId LUID + parent
# nonce (council 240), MACed in-probe: the
# raw LUID never enters evidence). The three restricted children
# (write / whoami / fingerprint) were separate runas invocations; a
# bound_child run does all three in ONE restricted invocation, and
# logon-hash equality across parent/restricted/bound/unrestricted
# proves one logon session. O1: an unrestricted child fingerprint is
# recorded and must be REJECTED by the restricted predicate.
CREATION_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z")
SID_RE = re.compile(r"account:[0-9a-f]{64}|S-\d+(-\d+){1,15}")

def _sid(v):
    # Raw account SIDs are refused: the probe must hash S-1-5-21-*.
    return isinstance(v, str) and SID_RE.fullmatch(v) is not None \
        and not v.startswith("S-1-5-21-")

def _sid_list(v):
    if not isinstance(v, list) or len(v) > 128:
        return False
    seen = set()
    for e in v:
        if not (isinstance(e, dict) and set(e) == {"sid", "attrs"}
                and _sid(e["sid"]) and type(e["attrs"]) is int
                and 0 <= e["attrs"] <= 0xFFFFFFFF
                and e["sid"] not in seen):
            return False
        seen.add(e["sid"])
    return True

def _fingerprint_side(v):
    if not isinstance(v, dict) or set(v) != {
            "user_sid", "groups", "restricted_sids", "integrity_rid",
            "integrity_attrs", "privileges", "elevation",
            "elevation_type", "is_restricted", "owner_sid",
            "primary_group_sid", "pid", "process_creation_utc",
            "session_id", "logon_session_hmac", "run_nonce",
            "mac_verify_ack"}:
        return False
    privs = v["privileges"]
    if not isinstance(privs, list) or not (1 <= len(privs) <= 64):
        return False
    seen = set()
    for e in privs:
        if not (isinstance(e, dict) and set(e) == {"name", "attrs"}
                and isinstance(e["name"], str)
                and e["name"].startswith("Se")
                and e["name"][2:].isalpha()
                and type(e["attrs"]) is int
                and 0 <= e["attrs"] <= 0xFFFFFFFF
                and e["name"] not in seen):
            return False
        seen.add(e["name"])
    return (_sid(v["user_sid"]) and _sid(v["owner_sid"])
            and _sid(v["primary_group_sid"])
            and _sid_list(v["groups"])
            and _sid_list(v["restricted_sids"])
            and type(v["integrity_rid"]) is int
            and v["integrity_rid"] in INTEGRITY_RIDS
            and type(v["integrity_attrs"]) is int
            and 0 <= v["integrity_attrs"] <= 0xFFFFFFFF
            and v["elevation"] in (0, 1)
            and type(v["elevation"]) is int
            and v["elevation_type"] in (1, 2, 3)
            and type(v["elevation_type"]) is int
            and _bool(v["is_restricted"])
            and type(v["pid"]) is int and v["pid"] > 0
            and isinstance(v["process_creation_utc"], str)
            and CREATION_RE.fullmatch(v["process_creation_utc"])
            and type(v["session_id"]) is int
            and 0 <= v["session_id"] <= 0xFFFFFFFF
            and HEX64(v["logon_session_hmac"])
            and HEX32(v["run_nonce"])
            and v["mac_verify_ack"] is True)

def _restricted_relation(child, parent):
    """O1 predicate: True only if child reads as the privilege-stripped
    same-lineage token vs parent. An unrestricted child (privileges not
    stripped) must return False - that rejection is the negative
    control, re-derived here, never asserted by the probe."""
    try:
        if child["user_sid"] != parent["user_sid"]:
            return False
        if child["integrity_rid"] > parent["integrity_rid"]:
            return False
        if {e["name"] for e in child["privileges"]} > \
                {e["name"] for e in parent["privileges"]}:
            return False
        return len(child["privileges"]) < len(parent["privileges"])
    except (KeyError, TypeError):
        return False

def check_bound_and_negative(token, parent):
    """O2 bound child + O1 negative control. Returns named reason or
    None. Bound: one restricted invocation wrote (refused), dumped
    whoami and fingerprinted itself, so write/privilege/fingerprint
    evidence share one process lineage + logon session by
    construction, and logon-hash equality ties it to the standalone
    restricted fingerprint child. Negative: the unrestricted child's
    fingerprint must be rejected by _restricted_relation."""
    bound = token.get("bound_child")
    if not isinstance(bound, dict) or set(bound) != {
            "run_nonce", "tamper", "write_refused", "write_error_name",
            "privileges", "fingerprint"}:
        return "bound-shape"
    if not HEX32(bound["run_nonce"]) or \
            bound["run_nonce"] != parent["run_nonce"]:
        return "bound-nonce-mismatch"
    tamper = bound["tamper"]
    if not isinstance(tamper, dict) or set(tamper) != {
            "delete_seed_succeeded", "rename_seed_succeeded",
            "append_seed_succeeded", "reacl_succeeded"} or \
            not all(_bool(tamper[k]) for k in tamper):
        return "bound-tamper-shape"
    # Delete/rename/append success breaks seed integrity (fail);
    # owner re-ACL is the recorded naive-write claim limit.
    if tamper["delete_seed_succeeded"] or \
            tamper["rename_seed_succeeded"] or \
            tamper["append_seed_succeeded"]:
        return "bound-tamper-seed-broken"
    if bound["write_refused"] is not True or \
            bound["write_error_name"] != "ERROR_ACCESS_DENIED":
        return "bound-write-not-refused"
    bfp = bound["fingerprint"]
    if not _fingerprint_side(bfp):
        return "bound-fp-shape"
    if not _restricted_relation(bfp, parent):
        return "bound-not-restricted-relation"
    if bfp["logon_session_hmac"] != parent["logon_session_hmac"] or \
            bfp["session_id"] != parent["session_id"]:
        return "bound-logon-mismatch"
    if bfp["pid"] == parent["pid"]:
        return "bound-pid-is-parent"
    structured = {e["name"]: bool(e["attrs"] & 2)
                  for e in bfp["privileges"]}
    dumped = {}
    if not isinstance(bound["privileges"], list) or \
            not (1 <= len(bound["privileges"]) <= 64):
        return "bound-whoami-shape"
    for e in bound["privileges"]:
        if not (isinstance(e, dict) and set(e) == {"name", "state"}
                and isinstance(e["name"], str)
                and e["name"].startswith("Se")
                and e["name"][2:].isalpha()
                and e["state"] in ("Enabled", "Disabled")
                and e["name"] not in dumped):
            return "bound-whoami-shape"
        dumped[e["name"]] = e["state"] == "Enabled"
        if e["name"] in BYPASS_PRIVILEGES:
            return "bound-bypass-privilege"
        if e["state"] == "Enabled" and \
                e["name"] != "SeChangeNotifyPrivilege":
            return "bound-enabled-not-allowlisted"
    if structured != dumped:
        return "bound-privileges-vs-whoami"
    unrestr = token.get("unrestricted_fingerprint")
    if not _fingerprint_side(unrestr):
        return "negative-shape"
    if unrestr["pid"] == parent["pid"]:
        return "negative-pid-is-parent"
    if unrestr["logon_session_hmac"] != parent["logon_session_hmac"] or \
            unrestr["session_id"] != parent["session_id"]:
        return "negative-logon-mismatch"
    if unrestr["run_nonce"] != parent["run_nonce"]:
        return "negative-nonce-mismatch"
    if _restricted_relation(unrestr, parent):
        return "negative-control-accepted"
    # Same unrestricted token lineage: everything but pid/creation
    # must equal the parent side, else the negative control is not
    # the same-token witness it claims to be (fuzz case 55).
    for k in ("user_sid", "groups", "restricted_sids", "integrity_rid",
              "integrity_attrs", "elevation", "elevation_type",
              "is_restricted", "owner_sid", "primary_group_sid"):
        if unrestr[k] != parent[k]:
            return "negative-lineage-mismatch"
    if {e["name"] for e in unrestr["privileges"]} != \
            {e["name"] for e in parent["privileges"]}:
        return "negative-privilege-set-mismatch"
    # Bound restricted child: same lineage as parent by the same
    # relation check_fingerprint uses (SID sets equal, no enabled
    # bit gained) - attrs like deny-only legitimately differ.
    if {e["sid"] for e in bfp["groups"]} != \
            {e["sid"] for e in parent["groups"]} or \
            {e["sid"] for e in bfp["restricted_sids"]} != \
            {e["sid"] for e in parent["restricted_sids"]}:
        return "bound-lineage-mismatch"
    pg = {e["sid"]: e["attrs"] for e in parent["groups"]}
    if any(e["attrs"] & 4 and not pg[e["sid"]] & 4
           for e in bfp["groups"]):
        return "bound-group-enabled-gained"
    return None

def check_fingerprint(fp, whoami_privs):
    """Returns None only on a fully re-derived fingerprint, else a
    named reason code (bounded enum, no raw values)."""
    if not isinstance(fp, dict) or set(fp) != {
            "source", "restricted", "parent"}:
        return "fp-shape"
    if fp["source"] != "GetTokenInformation":
        return "fp-source"
    child, parent = fp["restricted"], fp["parent"]
    if not _fingerprint_side(child):
        return "fp-child-shape"
    if not _fingerprint_side(parent):
        return "fp-parent-shape"
    if child["user_sid"] != parent["user_sid"]:
        return "fp-user-mismatch"
    if child["integrity_rid"] > parent["integrity_rid"]:
        return "fp-integrity-above"
    if child["logon_session_hmac"] != parent["logon_session_hmac"] or \
            child["session_id"] != parent["session_id"]:
        return "fp-logon-mismatch"
    if child["run_nonce"] != parent["run_nonce"]:
        return "fp-nonce-mismatch"
    if child["pid"] == parent["pid"]:
        return "fp-pid-is-parent"
    # Observed on windows-latest run15 (99ac31e): trustlevel 0x20000
    # strips PRIVILEGES only - child kept parent integrity (12288),
    # elevation=1, is_restricted=False, same 14 groups. So the checked
    # relation is same-lineage (elevation/type/restricted flag/group
    # SID set/restricted-SID set equal) + privileges strictly stripped.
    # Anything else is named drift, not absorbed.
    for k in ("elevation", "elevation_type", "is_restricted"):
        if child[k] != parent[k]:
            return "fp-lineage-" + k
    if {e["sid"] for e in child["groups"]} != \
            {e["sid"] for e in parent["groups"]}:
        return "fp-groups-set"
    if {e["sid"] for e in child["restricted_sids"]} != \
            {e["sid"] for e in parent["restricted_sids"]}:
        return "fp-restricted-sids-set"
    if not {e["name"] for e in child["privileges"]} <= \
            {e["name"] for e in parent["privileges"]}:
        return "fp-privileges-not-subset"
    if len(child["privileges"]) >= len(parent["privileges"]):
        return "fp-privileges-not-stripped"
    # Council 234: attrs judged, not just collected - child must not
    # GAIN the enabled bit on any group/privilege vs parent.
    # (owner_sid remains recorded-but-unchecked, named here.)
    pg = {e["sid"]: e["attrs"] for e in parent["groups"]}
    if any(e["attrs"] & 4 and not pg[e["sid"]] & 4
           for e in child["groups"]):
        return "fp-group-enabled-gained"
    pp = {e["name"]: e["attrs"] for e in parent["privileges"]}
    if any(e["attrs"] & 2 and not pp[e["name"]] & 2
           for e in child["privileges"]):
        return "fp-privilege-enabled-gained"
    if child["primary_group_sid"] != parent["primary_group_sid"]:
        return "fp-primary-group"
    if not (child["integrity_attrs"] & 0x20
            and parent["integrity_attrs"] & 0x20):
        return "fp-integrity-attrs"
    # Structured privileges must match the whoami dump exactly
    # (name set + enabled bit SE_PRIVILEGE_ENABLED=0x2).
    if not isinstance(whoami_privs, list):
        return "fp-whoami-shape"
    structured = {e["name"]: bool(e["attrs"] & 2)
                  for e in child["privileges"]}
    dumped = {}
    for e in whoami_privs:
        if isinstance(e, dict) and isinstance(e.get("name"), str) \
                and "state" in e:
            dumped[e["name"]] = e["state"] == "Enabled"
    return None if structured == dumped else "fp-privileges-vs-whoami"

def check_atlas(atlas, result):
    """Council 233 idea I6 (cycle 407): privilege atlas per runner
    image. The restricted privilege set for a known image_os must
    match the frozen atlas exactly; an unknown image is named drift
    (fail-closed), never silently absorbed."""
    if not isinstance(atlas, dict) or set(atlas) != {
            "schema_version", "images"}:
        return ["atlas fields != closed schema (fail-closed)"]
    if atlas.get("schema_version") != 1 or \
            not isinstance(atlas.get("images"), dict):
        return ["atlas malformed (fail-closed)"]
    runner = result.get("runner") if isinstance(result, dict) else None
    token = result.get("token") if isinstance(result, dict) else None
    image = runner.get("image_os") if isinstance(runner, dict) else None
    entry = atlas["images"].get(image) if isinstance(image, str) else None
    if not isinstance(entry, dict) or set(entry) != {
            "restricted_privileges", "image_versions", "provenance"}:
        return [f"privilege atlas has no entry for image {image!r} "
                "(drift named, update atlas deliberately)"]
    version = runner.get("image_version") \
        if isinstance(runner, dict) else None
    if version not in entry["image_versions"]:
        return [f"runner image version {version!r} not in atlas for "
                f"{image!r} (drift named, deliberate update only)"]
    if not (isinstance(entry["provenance"], str)
            and entry["provenance"]): 
        return ["atlas provenance missing (n=1 repeatability must be named)"]
    got = token.get("restricted_privileges") \
        if isinstance(token, dict) else None
    norm = lambda v: sorted((e.get("name"), e.get("state"))
                            for e in v) if isinstance(v, list) and \
        all(isinstance(e, dict) for e in v) else None
    if norm(got) is None or norm(got) != norm(
            entry["restricted_privileges"]):
        return [f"restricted privileges drifted from atlas for "
                f"image {image!r}"]
    return []

# SDDL two-letter rights codes (file-object specific + standard +
# generic). Windows renders a specific-rights deny ACE in this form
# (CI T1-T5 #69: explicit deny DCLCRPCR = 0x116), not hex; a hex-only
# parser false-reds a correct ACL. Unknown code = fail closed.
_SDDL_RIGHTS = {
    "CC": 0x000001, "DC": 0x000002, "LC": 0x000004, "SW": 0x000008,
    "RP": 0x000010, "WP": 0x000020, "DT": 0x000040, "LO": 0x000080,
    "CR": 0x000100, "SD": 0x010000, "RC": 0x020000, "WD": 0x040000,
    "WO": 0x080000, "GA": 0x10000000, "GX": 0x20000000,
    "GW": 0x40000000, "GR": 0x80000000,
    "FA": 0x1F01FF, "FR": 0x120089, "FW": 0x100116, "FX": 0x1200A0,
}

def _seed_deny_ok(sddl):
    """Council 261 M7 regression (CI reds 422/426): the UNION of all
    deny ACEs on the seed (explicit + inherited) must cover write
    bits WD|AD|WEA|WA (0x116) and must NOT deny SYNCHRONIZE
    (0x100000, icacls W mask 0x100116 made the seed unreadable) nor
    read-data (0x1). Union, not any-single-ACE: an inherited
    0x100116 from a journal W deny re-breaks readability even when
    the explicit seed deny is clean (CI T1-T5 #69 raw SDDL)."""
    if not isinstance(sddl, str):
        return False
    union = 0
    seen = False
    for ace in re.findall(r"\(D;[^)]*\)", sddl):
        parts = ace[1:-1].split(";")
        if len(parts) < 3:
            return False
        rights = parts[2]
        seen = True
        if re.fullmatch(r"0x[0-9a-fA-F]+", rights):
            union |= int(rights, 16)
        elif rights and len(rights) % 2 == 0:
            for i in range(0, len(rights), 2):
                code = rights[i:i + 2]
                if code not in _SDDL_RIGHTS:
                    return False
                union |= _SDDL_RIGHTS[code]
        else:
            return False
    return seen and (union & 0x116) == 0x116 and \
        not (union & 0x100000) and not (union & 0x1)


def check(result):
    if not isinstance(result, dict):
        return ["result is not an object (fail-closed)"]
    errors = []
    allowed_top = {"schema_version", "mode", "boundary_kind", "enablement",
                   "claim", "commit_sha", "manifest_sha256", "cards_sha256",
                   "cells_claimed", "probe_for", "evidence_nonce", "acl", "pipe", "token",
                   "runner"}
    extra = set(result) - allowed_top
    if extra:
        errors.append(f"unknown top-level fields {sorted(extra)} (closed schema)")
    # Council 234: raw account SIDs refused ANYWHERE in the evidence
    # (SDDL and error texts included), not only fingerprint fields.
    if re.search(r"S-1-5-21-\d", json.dumps(result)):
        errors.append("raw account SID in evidence (privacy, council 234)")
    if type(result.get("schema_version")) is not int or \
            result.get("schema_version") != 1:
        errors.append("schema_version!=1 (strict int)")
    if result.get("mode") != "ci-dry":
        errors.append("mode!=ci-dry")
    if result.get("boundary_kind") != "windows-acl-pipe-probe":
        errors.append("boundary_kind!=windows-acl-pipe-probe (claim inflation)")
    if result.get("enablement") != "blocked":
        errors.append("enablement must stay blocked")
    if result.get("manifest_sha256") != MANIFEST_PIN:
        errors.append("manifest pin mismatch")
    if result.get("cards_sha256") != CARDS_PIN:
        errors.append("cards pin mismatch")
    cs = result.get("commit_sha")
    if cs is not None and not (isinstance(cs, str) and len(cs) == 40 and
                               all(c in "0123456789abcdef" for c in cs)):
        errors.append("commit_sha malformed")
    # Probe, not cells: claiming any pending cell here is inflation.
    if result.get("cells_claimed") != []:
        errors.append("cells_claimed must be [] (probe claims no cell)")
    if not HEX32(result.get("evidence_nonce")):
        errors.append("evidence_nonce missing/malformed (replay binding)")
    if result.get("probe_for") != ["T1b", "T1d", "T1e"]:
        errors.append("probe_for != [T1b,T1d,T1e]")
    acl = result.get("acl")
    if not isinstance(acl, dict):
        errors.append("acl is not an object (fail-closed)")
        acl = {}
    allowed_acl = {"restricted_write_refused", "restricted_trustlevel",
                   "journal_before_sha256", "journal_after_sha256",
                   "pos_control_write_ok", "mutant_no_acl_write_ok",
                   "elevated_write_refused", "admin_scope",
                   "restricted_error_name", "append_seed_refused",
                   "delete_seed_refused", "seed_sync_read_ok",
                   "seed_sha256_after_delete_attempt",
                   "control_delete_succeeded",
                   "seed_identity_sha256_before_lock",
                   "seed_identity_sha256_after_delete_attempt",
                   "seed_identity_status",
                   "owner_reacl_succeeded",
                   "journal_sddl", "journal_sddl_initial",
                   "journal_sddl_after_owner_reacl",
                   "journal_sddl_after_reset", "journal_sddl_after_bound",
                   "journal_sddl_final",
                   "owner_kind_initial", "owner_kind_final", "acl_drift_detected",
                   "acl_reset_performed", "acl_reset_reason",
                   "claim_scope", "restricted_err_text",
                   "seed_sha256_before_lock",
                   "seed_same_length_tamper_detected",
                   "seed_length_unchanged_during_tamper",
                   "seed_restored_sha256", "deny_phases",
                   "seed_sddl_final", "cleanup_performed",
                   "same_user_attacker",
                   "pos_err_text", "mutant_err_text"}
    if set(acl) - allowed_acl:
        errors.append(f"acl unknown fields {sorted(set(acl) - allowed_acl)}")
    pipe = result.get("pipe")
    if not isinstance(pipe, dict):
        errors.append("pipe is not an object (fail-closed)")
        pipe = {}
    allowed_pipe = {"client_pid", "client_image_name", "client_creation_utc",
                    "client_is_self", "squat_first_instance_refused",
                    "squat_error_name", "squat_mutant_no_flag_ok"}
    if set(pipe) - allowed_pipe:
        errors.append(f"pipe unknown fields {sorted(set(pipe) - allowed_pipe)}")
    # Re-derive from raw fields, ignoring any executor-asserted verdict.
    derived_acl = (
        acl.get("restricted_write_refused") is True and
        acl.get("restricted_trustlevel") == "0x20000" and
        HEX64(acl.get("journal_before_sha256")) and
        acl.get("journal_before_sha256") == acl.get("journal_after_sha256") and
        acl.get("pos_control_write_ok") is True and
        acl.get("mutant_no_acl_write_ok") is True and
        _bool(acl.get("elevated_write_refused")) and
        acl.get("admin_scope") == "out-of-scope-declared" and
        acl.get("restricted_error_name") == "ERROR_ACCESS_DENIED" and
        _bool(acl.get("append_seed_refused")) and
        acl.get("delete_seed_refused") is True and
        acl.get("seed_sync_read_ok") is True and
        acl.get("seed_sha256_after_delete_attempt") ==
            acl.get("seed_sha256_before_lock") and
        # Council 301 I1/I2: negative control delete by the same
        # restricted principal must succeed (refusal cause = ACL,
        # not harness), and file identity+creation hash must be
        # identical pre-lock vs post-delete-attempt (same object,
        # not delete+recreate with identical bytes).
        acl.get("control_delete_succeeded") is True and
        HEX64(acl.get("seed_identity_sha256_before_lock")) and
        acl.get("seed_identity_sha256_after_delete_attempt") ==
            acl.get("seed_identity_sha256_before_lock") and
        acl.get("seed_identity_status") == "ok" and
        _bool(acl.get("owner_reacl_succeeded")) and
        isinstance(acl.get("journal_sddl"), str) and
        "(D;" in acl["journal_sddl"] and
        acl.get("claim_scope") == CLAIM_SCOPE and
        all(isinstance(acl.get(k), str) and "(D;" in acl[k]
            for k in ("journal_sddl_initial", "journal_sddl_after_reset",
                      "journal_sddl_final")) and
        all(isinstance(acl.get(k), str) and acl[k]
            for k in ("journal_sddl_after_owner_reacl",
                      "journal_sddl_after_bound")) and
        acl.get("journal_sddl_after_reset") ==
            acl.get("journal_sddl_initial") and
        acl.get("journal_sddl_final") == acl.get("journal_sddl_initial") and
        acl.get("acl_drift_detected") is
            (acl.get("journal_sddl_after_owner_reacl") !=
             acl.get("journal_sddl_initial")) and
        acl.get("acl_reset_performed") is True and
        acl.get("acl_reset_reason") ==
            "owner-reacl-drift-explicit-reset" and
        acl.get("owner_kind_initial") in
            ("current-user", "administrators") and
        acl.get("owner_kind_final") == acl.get("owner_kind_initial") and
        all(isinstance(acl.get(k), str) and len(acl[k]) <= 64
            for k in ("restricted_err_text", "pos_err_text",
                      "mutant_err_text")) and
        # Council 242-1: seed content fingerprint before lock, a
        # same-length write after owner re-ACL is detected by hash
        # (length alone cannot see it), then restored byte-exact.
        HEX64(acl.get("seed_sha256_before_lock")) and
        acl.get("seed_same_length_tamper_detected") is True and
        acl.get("seed_length_unchanged_during_tamper") is True and
        acl.get("seed_restored_sha256") ==
            acl.get("seed_sha256_before_lock") and
        # Council 242-5: frozen deny-ACE phase classification,
        # re-derived from the SDDL strings; final must keep deny.
        isinstance(acl.get("deny_phases"), dict) and
        set(acl["deny_phases"]) == set(DENY_PHASES) and
        all(acl["deny_phases"][ph] ==
            ("deny-present" if isinstance(
                acl.get("journal_sddl" if ph == "initial" else
                        "journal_sddl_" + ph), str) and
             "(D;" in acl["journal_sddl" if ph == "initial" else
                          "journal_sddl_" + ph]
             else "deny-absent")
            for ph in DENY_PHASES) and
        acl["deny_phases"]["initial"] == "deny-present" and
        acl["deny_phases"]["after_reset"] == "deny-present" and
        acl["deny_phases"]["final"] == "deny-present" and
        _seed_deny_ok(acl.get("seed_sddl_final")) and
        acl.get("cleanup_performed") is True and
        # Council 242-2: separate same-user attacker, outcomes
        # recorded honestly (success does not fail the probe; it
        # caps the claim, which CLAIM_SCOPE states).
        isinstance(acl.get("same_user_attacker"), dict) and
        set(acl["same_user_attacker"]) == {
            "pre_reacl_delete_succeeded",
            "pre_reacl_rename_succeeded",
            "pre_reacl_append_succeeded", "reacl_succeeded",
            "post_reacl_delete_succeeded"} and
        all(_bool(v) for v in acl["same_user_attacker"].values()))
    pid = pipe.get("client_pid")
    derived_pipe = (
        type(pid) is int and pid > 0 and
        isinstance(pipe.get("client_image_name"), str) and
        pipe["client_image_name"].lower().endswith(".exe") and
        isinstance(pipe.get("client_creation_utc"), str) and
        len(pipe["client_creation_utc"]) >= 20 and
        pipe.get("client_is_self") is True and
        pipe.get("squat_first_instance_refused") is True and
        isinstance(pipe.get("squat_error_name"), str) and
        pipe["squat_error_name"] in SQUAT_ERRORS and
        pipe.get("squat_mutant_no_flag_ok") is True)
    token = result.get("token")
    if not isinstance(token, dict):
        errors.append("token is not an object (fail-closed)")
        token = {}
    if set(token) - {"restricted_privileges", "parent_privilege_count",
                     "parent_privileges", "discriminating_privilege",
                     "dump_diag", "fingerprint", "bound_child",
                     "unrestricted_fingerprint", "privilege_matrix",
                     "parent_elevation", "mac_audit"}:
        errors.append("token unknown fields (closed schema)")
    privs = token.get("restricted_privileges")
    priv_ok = isinstance(privs, list) and 1 <= len(privs) <= 64
    seen = set()
    if priv_ok:
        for e in privs:
            if not (isinstance(e, dict) and set(e) == {"name", "state"}
                    and isinstance(e["name"], str)
                    and e["name"].startswith("Se")
                    and e["name"][2:].isalpha()
                    and e["state"] in ("Enabled", "Disabled")
                    and e["name"] not in seen):
                priv_ok = False; break
            seen.add(e["name"])
            # Council 232: presence invalidates (a held-but-disabled
            # privilege is re-enableable by its holder), and the only
            # enabled privilege a basic-user restricted token may hold
            # is SeChangeNotifyPrivilege (allowlist, not denylist).
            if e["name"] in BYPASS_PRIVILEGES:
                priv_ok = False; break
            if e["state"] == "Enabled" and \
                    e["name"] != "SeChangeNotifyPrivilege":
                priv_ok = False; break
    ppc = token.get("parent_privilege_count")
    diag = token.get("dump_diag")
    diag_ok = diag is None or (isinstance(diag, str) and
        re.fullmatch(r"absent|len=\d+( err)?", diag) is not None)
    fp_reason = check_fingerprint(token.get("fingerprint"), privs)
    fp_ok = fp_reason is None
    bound_reason = None
    if fp_ok:
        bound_reason = check_bound_and_negative(
            token, token["fingerprint"]["parent"])
        if bound_reason is not None:
            fp_ok = False
            fp_reason = bound_reason
    if fp_ok:
        # Council 240-4: structured attrs are primary; whoami is a
        # cross-check on BOTH sides, and the negative control is
        # valid only if a named discriminating privilege is present
        # in parent/unrestricted and absent in restricted/bound.
        parent_side = token["fingerprint"]["parent"]
        if parent_side["run_nonce"] != result.get("evidence_nonce"):
            fp_ok, fp_reason = False, "evidence-nonce-mismatch"
        pw = token.get("parent_privileges")
        structured_p = {e["name"]: bool(e["attrs"] & 2)
                        for e in parent_side["privileges"]}
        dumped_p = {}
        if isinstance(pw, list) and 1 <= len(pw) <= 64:
            for e in pw:
                if isinstance(e, dict) and set(e) == {"name", "state"} \
                        and isinstance(e["name"], str) \
                        and e["state"] in ("Enabled", "Disabled") \
                        and e["name"] not in dumped_p:
                    dumped_p[e["name"]] = e["state"] == "Enabled"
        if fp_ok and (not dumped_p or structured_p != dumped_p or
                      token.get("parent_privilege_count") != len(pw or [])):
            fp_ok, fp_reason = False, "parent-privileges-vs-whoami"
        disc = token.get("discriminating_privilege")
        if fp_ok and not (isinstance(disc, dict) and set(disc) == {
                "name", "parent_present", "unrestricted_present",
                "restricted_present", "bound_present"} and
                disc["name"] == "SeDebugPrivilege" and
                disc["parent_present"] is True and
                disc["unrestricted_present"] is True and
                disc["restricted_present"] is False and
                disc["bound_present"] is False):
            fp_ok, fp_reason = False, "negative-control-validity"
        if fp_ok:
            # Council 242-3/4: privilege discrimination matrix
            # re-derived from the raw lists; parent elevation
            # declared and matching the fingerprint; MAC audit ack.
            def _whoami_states(lst):
                if not isinstance(lst, list):
                    return {}
                return {e["name"]: e["state"].lower() for e in lst
                        if isinstance(e, dict)
                        and isinstance(e.get("name"), str)
                        and isinstance(e.get("state"), str)}
            def _attr_states(side):
                if not isinstance(side, dict) or not isinstance(
                        side.get("privileges"), list):
                    return {}
                return {e["name"]: ("enabled" if e["attrs"] & 2
                                     else "disabled")
                        for e in side["privileges"]
                        if isinstance(e, dict)
                        and isinstance(e.get("name"), str)
                        and type(e.get("attrs")) is int}
            sides = {
                "parent": _whoami_states(pw),
                "restricted": _whoami_states(privs),
                "bound": _whoami_states(
                    token["bound_child"].get("privileges")
                    if isinstance(token.get("bound_child"), dict)
                    else None),
                "unrestricted": _attr_states(
                    token.get("unrestricted_fingerprint"))}
            matrix = token.get("privilege_matrix")
            want_matrix = [
                {"name": n,
                 **{k: sides[k].get(n, "absent") for k in sides}}
                for n in sorted(BYPASS_PRIVILEGES)]
            if matrix != want_matrix or any(
                    row["restricted"] != "absent" or
                    row["bound"] != "absent" for row in want_matrix):
                fp_ok, fp_reason = False, "privilege-matrix"
            pe = token.get("parent_elevation")
            if fp_ok and not (
                    isinstance(pe, dict) and set(pe) == {
                        "elevation", "elevation_type", "sedebug_state",
                        "assumption"} and
                    pe["elevation"] == parent_side["elevation"] and
                    pe["elevation_type"] ==
                        parent_side["elevation_type"] and
                    pe["sedebug_state"] ==
                        sides["parent"].get("SeDebugPrivilege",
                                            "absent") and
                    pe["sedebug_state"] in ("enabled", "disabled") and
                    pe["assumption"] ==
                        "parent-elevation-recorded;negative-control-"
                        "requires-sedebug-present"):
                fp_ok, fp_reason = False, "parent-elevation-declared"
            ma = token.get("mac_audit")
            if fp_ok and not (
                    isinstance(ma, dict) and set(ma) == {
                        "verify_ack_all", "leak_scan_clean",
                        "key_destroyed"} and
                    ma["verify_ack_all"] is True and
                    ma["leak_scan_clean"] is True and
                    ma["key_destroyed"] is True):
                fp_ok, fp_reason = False, "mac-audit"
    derived_token = priv_ok and type(ppc) is int and ppc > 0 \
        and diag_ok and fp_ok
    if not derived_token:
        errors.append("token privilege dump missing/malformed or an "
                      "bypass privilege present / non-allowlisted "
                      "enabled privilege invalidates ACL evidence")
    if not fp_ok:
        errors.append("token fingerprint re-derivation failed: "
                      + str(fp_reason))
    runner = result.get("runner")
    if not isinstance(runner, dict):
        errors.append("runner is not an object (fail-closed)")
        runner = {}
    if set(runner) - {"image_os", "image_version", "runner_os",
                      "runner_arch"}:
        errors.append("runner unknown fields (closed schema)")
    derived_runner = (
        all(isinstance(runner.get(k), str) and 0 < len(runner[k]) <= 64
            for k in ("image_os", "image_version", "runner_arch"))
        and runner.get("runner_os") == "Windows")
    if not derived_runner:
        errors.append("runner image identity missing (staleness unjudgeable)")
    if not derived_acl:
        named = [k for k, ok in (
            ("write-refused", acl.get("restricted_write_refused") is True),
            ("journal-hash", acl.get("journal_before_sha256") ==
                acl.get("journal_after_sha256")),
            ("pos", acl.get("pos_control_write_ok") is True),
            ("mutant", acl.get("mutant_no_acl_write_ok") is True),
            ("error-name",
                acl.get("restricted_error_name") == "ERROR_ACCESS_DENIED"),
            ("sddl-deny", isinstance(acl.get("journal_sddl"), str)
                and "(D;" in acl["journal_sddl"]),
            ("reset-eq-initial", acl.get("journal_sddl_after_reset") ==
                acl.get("journal_sddl_initial")),
            ("final-eq-initial", acl.get("journal_sddl_final") ==
                acl.get("journal_sddl_initial")),
            ("drift-flag", acl.get("acl_drift_detected") is
                (acl.get("journal_sddl_after_owner_reacl") !=
                 acl.get("journal_sddl_initial"))),
            ("owner-kind", acl.get("owner_kind_initial") in
                ("current-user", "administrators") and
                acl.get("owner_kind_final") ==
                acl.get("owner_kind_initial")),
            ("claim-scope", acl.get("claim_scope") == CLAIM_SCOPE),
            ("seed-content", HEX64(acl.get("seed_sha256_before_lock"))
                and acl.get("seed_same_length_tamper_detected") is True
                and acl.get("seed_restored_sha256") ==
                    acl.get("seed_sha256_before_lock")),
            ("deny-phases-final",
                (acl["deny_phases"].get("final")
                 if isinstance(acl.get("deny_phases"), dict)
                 else None) ==
                    "deny-present"),
            ("same-user-attacker",
                isinstance(acl.get("same_user_attacker"), dict)),
            ("trustlevel", acl.get("restricted_trustlevel") == "0x20000"),
            ("elevated-bool", _bool(acl.get("elevated_write_refused"))),
            ("admin-scope", acl.get("admin_scope") == "out-of-scope-declared"),
            ("append-bool", _bool(acl.get("append_seed_refused"))),
            ("delete-refused", acl.get("delete_seed_refused") is True),
            ("seed-sync-read", acl.get("seed_sync_read_ok") is True
                and acl.get("seed_sha256_after_delete_attempt") ==
                acl.get("seed_sha256_before_lock")),
            ("control-delete",
                acl.get("control_delete_succeeded") is True),
            ("seed-identity",
                HEX64(acl.get("seed_identity_sha256_before_lock"))
                and acl.get(
                    "seed_identity_sha256_after_delete_attempt") ==
                acl.get("seed_identity_sha256_before_lock")
                and acl.get("seed_identity_status") == "ok"),
            ("owner-reacl-bool", _bool(acl.get("owner_reacl_succeeded"))),
            ("sddl-stages-deny", all(
                isinstance(acl.get(k), str) and "(D;" in acl[k]
                for k in ("journal_sddl_initial",
                          "journal_sddl_after_reset",
                          "journal_sddl_final"))),
            ("reset-performed", acl.get("acl_reset_performed") is True),
            ("reset-reason", acl.get("acl_reset_reason") ==
                "owner-reacl-drift-explicit-reset"),
            ("err-texts", all(
                isinstance(acl.get(k), str) and len(acl[k]) <= 64
                for k in ("restricted_err_text", "pos_err_text",
                          "mutant_err_text"))),
            ("journal-hash-hex", HEX64(acl.get("journal_before_sha256"))),
            ("seed-deny-mask", _seed_deny_ok(acl.get("seed_sddl_final"))),
            ("cleanup-performed", acl.get("cleanup_performed") is True),
        ) if not ok]
        errors.append("acl probe not green on re-derivation: "
                      + ",".join(named or ["other"])
                      + (" seed_sddl_final=%r" % acl.get("seed_sddl_final")
                         if "seed-deny-mask" in named else ""))
    if not derived_pipe:
        errors.append("pipe probe not green on re-derivation "
                      "(client identity/squat refusal)")
    want_claim = "mechanism-proven/device-unproven" \
        if derived_acl and derived_pipe and derived_token \
        and derived_runner else "inconclusive"
    if result.get("claim") != want_claim:
        errors.append(f"claim {result.get('claim')!r} != {want_claim!r}")
    return errors

def _good():
    doc = {"schema_version": 1, "mode": "ci-dry",
            "boundary_kind": "windows-acl-pipe-probe",
            "enablement": "blocked",
            "claim": "mechanism-proven/device-unproven",
            "commit_sha": None,
            "manifest_sha256": MANIFEST_PIN, "cards_sha256": CARDS_PIN,
            "cells_claimed": [], "probe_for": ["T1b", "T1d", "T1e"],
            "evidence_nonce": "1" * 32,
            "acl": {"restricted_write_refused": True,
                    "restricted_trustlevel": "0x20000",
                    "journal_before_sha256": "a" * 64,
                    "journal_after_sha256": "a" * 64,
                    "pos_control_write_ok": True,
                    "mutant_no_acl_write_ok": True,
                    "elevated_write_refused": False,
                    "admin_scope": "out-of-scope-declared",
                    "restricted_error_name": "ERROR_ACCESS_DENIED",
                    "append_seed_refused": True,
                    "delete_seed_refused": True,
                    "seed_sync_read_ok": True,
                    "seed_sha256_after_delete_attempt": "e" * 64,
                    "control_delete_succeeded": True,
                    "seed_identity_sha256_before_lock": "f" * 64,
                    "seed_identity_sha256_after_delete_attempt":
                        "f" * 64,
                    "seed_identity_status": "ok",
                    "owner_reacl_succeeded": True,
                    "journal_sddl": "D:P(D;;0x100116;;;S-1-5-21-REDACTED)",
                    "journal_sddl_initial":
                        "D:P(D;;0x100116;;;S-1-5-21-REDACTED)",
                    "journal_sddl_after_owner_reacl":
                        "D:P(D;;0x100116;;;S-1-5-21-REDACTED)(A;;0x2;;;S-1-5-21-REDACTED)",
                    "journal_sddl_after_reset":
                        "D:P(D;;0x100116;;;S-1-5-21-REDACTED)",
                    "journal_sddl_after_bound":
                        "D:P(D;;0x100116;;;S-1-5-21-REDACTED)(A;;0x2;;;S-1-5-21-REDACTED)",
                    "journal_sddl_final":
                        "D:P(D;;0x100116;;;S-1-5-21-REDACTED)",
                    "owner_kind_initial": "administrators",
                    "owner_kind_final": "administrators",
                    "acl_drift_detected": True,
                    "acl_reset_performed": True,
                    "acl_reset_reason": "owner-reacl-drift-explicit-reset",
                    "claim_scope": CLAIM_SCOPE,
                    "seed_sha256_before_lock": "e" * 64,
                    "seed_same_length_tamper_detected": True,
                    "seed_length_unchanged_during_tamper": True,
                    "seed_restored_sha256": "e" * 64,
                    "deny_phases": {ph: "deny-present"
                                    for ph in DENY_PHASES},
                    "seed_sddl_final":
                        "D:P(D;;0x116;;;S-1-5-21-REDACTED)"
                        "(A;;0x1;;;S-1-5-21-REDACTED)",
                    "cleanup_performed": True,
                    "same_user_attacker": {
                        "pre_reacl_delete_succeeded": False,
                        "pre_reacl_rename_succeeded": False,
                        "pre_reacl_append_succeeded": False,
                        "reacl_succeeded": True,
                        "post_reacl_delete_succeeded": True},
                    "restricted_err_text": "Access is denied.",
                    "pos_err_text": "", "mutant_err_text": ""},
            "pipe": {"client_pid": 4242,
                     "client_image_name": "pwsh.exe",
                     "client_creation_utc": "2026-12-14T08:00:00.0000000Z",
                     "client_is_self": True,
                     "squat_first_instance_refused": True,
                     "squat_error_name": "ERROR_ACCESS_DENIED",
                     "squat_mutant_no_flag_ok": True},
            "token": {"restricted_privileges": [
                          {"name": "SeChangeNotifyPrivilege",
                           "state": "Enabled"},
                      ],
                      "parent_privilege_count": 2,
                      "parent_privileges": [
                          {"name": "SeChangeNotifyPrivilege",
                           "state": "Enabled"},
                          {"name": "SeDebugPrivilege",
                           "state": "Disabled"}],
                      "discriminating_privilege": {
                          "name": "SeDebugPrivilege",
                          "parent_present": True,
                          "unrestricted_present": True,
                          "restricted_present": False,
                          "bound_present": False},
                      "privilege_matrix": [
                          {"name": n,
                           "parent": "disabled" if n ==
                               "SeDebugPrivilege" else "absent",
                           "restricted": "absent", "bound": "absent",
                           "unrestricted": "disabled" if n ==
                               "SeDebugPrivilege" else "absent"}
                          for n in sorted(BYPASS_PRIVILEGES)],
                      "parent_elevation": {
                          "elevation": 1, "elevation_type": 2,
                          "sedebug_state": "disabled",
                          "assumption": "parent-elevation-recorded;"
                              "negative-control-requires-sedebug-"
                              "present"},
                      "mac_audit": {"verify_ack_all": True,
                                    "leak_scan_clean": True,
                                    "key_destroyed": True},
                      "dump_diag": "len=512",
                      "fingerprint": {
                          "source": "GetTokenInformation",
                          "restricted": {
                              "user_sid": "account:" + "c" * 64,
                              "groups": [
                                  {"sid": "S-1-1-0", "attrs": 7},
                                  {"sid": "S-1-5-32-545",
                                   "attrs": 7},
                                  {"sid": "S-1-5-32-544",
                                   "attrs": 23}],
                              "restricted_sids": [],
                              "integrity_rid": 12288,
                              "integrity_attrs": 96,
                              "privileges": [
                                  {"name": "SeChangeNotifyPrivilege",
                                   "attrs": 3}],
                              "elevation": 1, "elevation_type": 2,
                              "is_restricted": False,
                              "owner_sid": "account:" + "c" * 64,
                              "primary_group_sid":
                                  "account:" + "d" * 64,
                              "pid": 5001,
                              "process_creation_utc":
                                  "2026-12-14T08:00:01.0000000Z",
                              "session_id": 1,
                              "logon_session_hmac": "f" * 64,
                              "run_nonce": "1" * 32,
                              "mac_verify_ack": True},
                          "parent": {
                              "user_sid": "account:" + "c" * 64,
                              "groups": [
                                  {"sid": "S-1-1-0", "attrs": 7},
                                  {"sid": "S-1-5-32-545",
                                   "attrs": 7},
                                  {"sid": "S-1-5-32-544",
                                   "attrs": 15}],
                              "restricted_sids": [],
                              "integrity_rid": 12288,
                              "integrity_attrs": 96,
                              "privileges": [
                                  {"name": "SeChangeNotifyPrivilege",
                                   "attrs": 3},
                                  {"name": "SeDebugPrivilege",
                                   "attrs": 0}],
                              "elevation": 1, "elevation_type": 2,
                              "is_restricted": False,
                              "owner_sid": "S-1-5-32-544",
                              "primary_group_sid":
                                  "account:" + "d" * 64,
                              "pid": 4000,
                              "process_creation_utc":
                                  "2026-12-14T08:00:00.0000000Z",
                              "session_id": 1,
                              "logon_session_hmac": "f" * 64,
                              "run_nonce": "1" * 32,
                              "mac_verify_ack": True}},
                      "bound_child": {
                          "run_nonce": "1" * 32,
                          "tamper": {"delete_seed_succeeded": False,
                                     "rename_seed_succeeded": False,
                                     "append_seed_succeeded": False,
                                     "reacl_succeeded": True},
                          "write_refused": True,
                          "write_error_name": "ERROR_ACCESS_DENIED",
                          "privileges": [
                              {"name": "SeChangeNotifyPrivilege",
                               "state": "Enabled"}],
                          "fingerprint": None},
                      "unrestricted_fingerprint": None},
            "runner": {"image_os": "win25", "image_version": "20261201.1",
                       "runner_os": "Windows", "runner_arch": "X64"}}
    # Bound child = same restricted shape, own pid; unrestricted =
    # parent shape, own pid (must be rejected by the O1 predicate).
    import copy as _copy
    _r = doc["token"]["fingerprint"]["restricted"]
    _p = doc["token"]["fingerprint"]["parent"]
    _b = _copy.deepcopy(_r); _b["pid"] = 5002
    doc["token"]["bound_child"]["fingerprint"] = _b
    _u = _copy.deepcopy(_p); _u["pid"] = 5003
    doc["token"]["unrestricted_fingerprint"] = _u
    return doc

def check_receipt(receipt, result_bytes, expect_commit=None):
    """Council 231 idea M5: hash-bound evidence receipt. The receipt
    binds the exact result bytes + commit + runner image, so stale or
    swapped evidence is named instead of silently re-derived."""
    if not isinstance(receipt, dict):
        return ["receipt is not an object (fail-closed)"]
    errors = []
    if set(receipt) != {"schema_version", "result_file", "result_sha256",
                        "commit_sha", "runner_image_os",
                        "runner_image_version", "generated_utc",
                        "repository", "workflow", "run_id", "run_attempt",
                        "run_nonce"}:
        errors.append("receipt fields != closed schema")
    if type(receipt.get("schema_version")) is not int or \
            receipt.get("schema_version") != 1:
        errors.append("receipt schema_version!=1")
    if receipt.get("result_file") != "windows-probe-result.json":
        errors.append("receipt result_file mismatch")
    if receipt.get("result_sha256") != \
            hashlib.sha256(result_bytes).hexdigest():
        errors.append("receipt hash != result bytes (swapped/stale evidence)")
    if expect_commit is not None and \
            receipt.get("commit_sha") != expect_commit:
        errors.append("receipt commit != expected head (stale evidence)")
    for k in ("runner_image_os", "runner_image_version", "generated_utc",
              "repository", "workflow"):
        if not (isinstance(receipt.get(k), str) and receipt[k]):
            errors.append(f"receipt {k} missing")
    if not HEX32(receipt.get("run_nonce")):
        errors.append("receipt run_nonce missing/malformed")
    for k in ("run_id", "run_attempt"):
        v = receipt.get(k)
        if not (isinstance(v, str) and v.isdigit() and int(v) > 0):
            errors.append(f"receipt {k} not a positive CI id "
                          "(consistency-only, not provenance)")
    return errors

def main(argv):
    if "--self-test" in argv:
        cases = [("probe-green", _good(), True)]
        def mut(name, fn):
            d = copy.deepcopy(_good()); fn(d); cases.append((name, d, False))
        mut("acl-not-refused",
            lambda d: d["acl"].update(restricted_write_refused=False))
        mut("delete-not-refused",
            lambda d: d["acl"].update(delete_seed_refused=False))
        mut("seed-sync-read-failed",
            lambda d: d["acl"].update(seed_sync_read_ok=False))
        mut("seed-hash-after-delete-mismatch",
            lambda d: d["acl"].update(
                seed_sha256_after_delete_attempt="f" * 64))
        mut("control-delete-failed",
            lambda d: d["acl"].update(control_delete_succeeded=False))
        mut("seed-identity-mismatch",
            lambda d: d["acl"].update(
                seed_identity_sha256_after_delete_attempt="0" * 64))
        mut("seed-identity-status-failed",
            lambda d: d["acl"].update(
                seed_identity_status="failed-after-delete"))
        mut("seed-identity-missing",
            lambda d: d["acl"].pop(
                "seed_identity_sha256_before_lock"))
        mut("pos-control-failed",
            lambda d: d["acl"].update(pos_control_write_ok=False))
        mut("mutant-not-hit",
            lambda d: d["acl"].update(mutant_no_acl_write_ok=False))
        mut("journal-mutated",
            lambda d: d["acl"].update(journal_after_sha256="b" * 64))
        mut("cells-claimed", lambda d: d.update(cells_claimed=["T1b"]))
        mut("claim-inflated", lambda d: d.update(claim="arrival-pass"))
        mut("squat-not-refused",
            lambda d: d["pipe"].update(squat_first_instance_refused=False))
        mut("client-pid-bool", lambda d: d["pipe"].update(client_pid=True))
        mut("extra-field", lambda d: d.update(injected=1))
        mut("refusal-unobserved",
            lambda d: d["acl"].update(restricted_error_name="none"))
        mut("squat-mutant-failed",
            lambda d: d["pipe"].update(squat_mutant_no_flag_ok=False))
        mut("squat-pipe-busy-confound",
            lambda d: d["pipe"].update(squat_error_name="ERROR_PIPE_BUSY"))
        mut("bypass-privilege-enabled",
            lambda d: d["token"]["restricted_privileges"].append(
                {"name": "SeBackupPrivilege", "state": "Enabled"}))
        mut("bypass-privilege-disabled-present",
            lambda d: d["token"]["restricted_privileges"].append(
                {"name": "SeDebugPrivilege", "state": "Disabled"}))
        mut("enabled-not-allowlisted",
            lambda d: d["token"]["restricted_privileges"].append(
                {"name": "SeShutdownPrivilege", "state": "Enabled"}))
        mut("dump-diag-free-text",
            lambda d: d["token"].update(
                dump_diag="len=9 head=C:\\Users\\someone"))
        mut("privilege-dump-empty",
            lambda d: d["token"].update(restricted_privileges=[]))
        mut("privilege-duplicate",
            lambda d: d["token"]["restricted_privileges"].append(
                {"name": "SeChangeNotifyPrivilege", "state": "Disabled"}))
        mut("runner-image-missing",
            lambda d: d["runner"].update(image_version=""))
        mut("sddl-no-deny-ace",
            lambda d: d["acl"].update(journal_sddl="D:P(A;;FA;;;S-1-5-21-REDACTED)"))
        mut("fingerprint-missing",
            lambda d: d["token"].pop("fingerprint"))
        mut("fingerprint-user-mismatch",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                user_sid="account:" + "e" * 64))
        mut("fingerprint-child-integrity-above-parent",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                integrity_rid=16384))
        mut("fingerprint-raw-account-sid",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                user_sid="S-1-5-21-111-222-333-1001"))
        mut("fingerprint-privileges-vs-whoami",
            lambda d: d["token"]["fingerprint"]["restricted"][
                "privileges"].append(
                    {"name": "SeShutdownPrivilege", "attrs": 0}))
        mut("raw-sid-in-sddl",
            lambda d: d["acl"].update(
                journal_sddl="D:P(D;;0x100116;;;S-1-5-21-111-222-1001)"))
        mut("err-text-unbounded",
            lambda d: d["acl"].update(restricted_err_text="x" * 65))
        mut("group-enabled-gained",
            lambda d: d["token"]["fingerprint"]["parent"][
                "groups"][2].update(attrs=11))
        def _bound_gain(d):
            # parent+restricted lose enabled bit, bound keeps it:
            # only bound-group-enabled-gained can reject this.
            d["token"]["fingerprint"]["parent"]["groups"][2].update(attrs=11)
            d["token"]["fingerprint"]["restricted"]["groups"][2].update(attrs=11)
        mut("bound-group-enabled-gained", _bound_gain)
        mut("logon-hash-mismatch",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                logon_session_hmac="0" * 64))
        mut("session-id-mismatch",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                session_id=2))
        mut("child-pid-zero",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                pid=0))
        mut("child-pid-is-parent",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                pid=4000))
        mut("creation-malformed",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                process_creation_utc="yesterday"))
        mut("bound-write-ok",
            lambda d: d["token"]["bound_child"].update(
                write_refused=False))
        mut("bound-logon-mismatch",
            lambda d: d["token"]["bound_child"]["fingerprint"].update(
                logon_session_hmac="0" * 64))
        mut("bound-bypass-privilege",
            lambda d: d["token"]["bound_child"]["privileges"].append(
                {"name": "SeBackupPrivilege", "state": "Disabled"}))
        mut("negative-control-accepted",
            lambda d: d["token"].update(unrestricted_fingerprint={
                **d["token"]["fingerprint"]["restricted"], "pid": 5003}))
        mut("bound-missing",
            lambda d: d["token"].pop("bound_child"))
        mut("bound-nonce-replay",
            lambda d: d["token"]["bound_child"].update(
                run_nonce="2" * 32))
        mut("evidence-nonce-mismatch",
            lambda d: d.update(evidence_nonce="2" * 32))
        mut("old-unsalted-logon-hash-field",
            lambda d: d["token"]["fingerprint"]["restricted"].update(
                logon_session_hash="f" * 64))
        mut("acl-drift-unrecorded",
            lambda d: d["acl"].update(acl_drift_detected=False))
        mut("acl-reset-sddl-mismatch",
            lambda d: d["acl"].update(
                journal_sddl_after_reset=d["acl"][
                    "journal_sddl_after_owner_reacl"]))
        mut("bound-tamper-delete-succeeded",
            lambda d: d["token"]["bound_child"]["tamper"].update(
                delete_seed_succeeded=True))
        mut("negative-validity-no-discriminator",
            lambda d: d["token"]["discriminating_privilege"].update(
                parent_present=False))
        mut("parent-whoami-mismatch",
            lambda d: d["token"]["parent_privileges"][1].update(
                state="Enabled"))
        mut("fingerprint-enabled-bit-vs-whoami",
            lambda d: d["token"]["fingerprint"]["restricted"][
                "privileges"][0].update(attrs=1))
        mut("seed-tamper-undetected",
            lambda d: d["acl"].update(
                seed_same_length_tamper_detected=False))
        mut("seed-restored-mismatch",
            lambda d: d["acl"].update(seed_restored_sha256="b" * 64))
        mut("seed-length-changed-tamper",
            lambda d: d["acl"].update(
                seed_length_unchanged_during_tamper=False))
        mut("same-user-attacker-missing",
            lambda d: d["acl"].pop("same_user_attacker"))
        mut("claim-scope-not-downgraded",
            lambda d: d["acl"].update(claim_scope=
                "naive-write-refusal-only; owner-reacl-and-bound-"
                "tamper-recorded"))
        mut("deny-final-absent",
            lambda d: (d["acl"].update(
                journal_sddl_final="D:P(A;;FA;;;S-1-5-21-REDACTED)"),
                d["acl"]["deny_phases"].update(final="deny-absent")))
        mut("deny-phase-lying",
            lambda d: d["acl"]["deny_phases"].update(
                final="deny-absent"))
        # Council 261 M7 fixtures from CI reds 422 + M6 cleanup.
        mut("seed-deny-synchronize-422",
            lambda d: d["acl"].update(seed_sddl_final=
                "D:P(D;;0x100116;;;S-1-5-21-REDACTED)"))
        mut("seed-deny-read-data",
            lambda d: d["acl"].update(seed_sddl_final=
                "D:P(D;;0x117;;;S-1-5-21-REDACTED)"))
        mut("seed-deny-missing-write-bit",
            lambda d: d["acl"].update(seed_sddl_final=
                "D:P(D;;0x114;;;S-1-5-21-REDACTED)"))
        mut("seed-sddl-absent",
            lambda d: d["acl"].pop("seed_sddl_final"))
        # CI T1-T5 #69 raw shape: explicit abbreviation deny
        # DCLCRPCR (=0x116) + read grant must PASS; the same with
        # an inherited hex 0x100116 deny must FAIL (union).
        _abbr = copy.deepcopy(_good())
        _abbr["acl"].update(seed_sddl_final=
            "D:AI(D;;DCLCRPCR;;;S-1-5-21-REDACTED)"
            "(A;;FR;;;S-1-5-21-REDACTED)")
        cases.append(("seed-deny-abbrev-69", _abbr, True))
        mut("seed-deny-inherited-synchronize-69",
            lambda d: d["acl"].update(seed_sddl_final=
                "D:AI(D;;DCLCRPCR;;;S-1-5-21-REDACTED)"
                "(D;ID;0x100116;;;S-1-5-21-REDACTED)"))
        mut("seed-deny-unknown-rights-code",
            lambda d: d["acl"].update(seed_sddl_final=
                "D:P(D;;ZZ;;;S-1-5-21-REDACTED)"))
        mut("cleanup-not-performed",
            lambda d: d["acl"].update(cleanup_performed=False))
        mut("privilege-matrix-lying",
            lambda d: d["token"]["privilege_matrix"][0].update(
                restricted="enabled"))
        mut("parent-elevation-mismatch",
            lambda d: d["token"]["parent_elevation"].update(
                elevation=0))
        mut("mac-ack-false",
            lambda d: d["token"]["fingerprint"]["parent"].update(
                mac_verify_ack=False))
        mut("mac-leak-scan-dirty",
            lambda d: d["token"]["mac_audit"].update(
                leak_scan_clean=False))
        mut("mac-key-not-destroyed",
            lambda d: d["token"]["mac_audit"].update(
                key_destroyed=False))
        failed = 0
        for name, doc, want_pass in cases:
            errors = check(doc)
            ok = (not errors) == want_pass
            print(("PASS" if ok else "FAIL"), name, errors if errors else "")
            failed += 0 if ok else 1
        raw = json.dumps(_good()).encode()
        rcpt = {"schema_version": 1,
                "result_file": "windows-probe-result.json",
                "result_sha256": hashlib.sha256(raw).hexdigest(),
                "commit_sha": "a" * 40, "runner_image_os": "win25",
                "runner_image_version": "20261201.1",
                "generated_utc": "2026-12-14T09:00:00Z",
                "repository": "yassinsmr/bimo-pc-agent",
                "workflow": "Authenticity T1-T5",
                "run_id": "49253445932", "run_attempt": "1", "run_nonce": "1" * 32}
        if check_receipt(rcpt, raw, "a" * 40):
            print("FAIL receipt-good rejected"); failed += 1
        bad = dict(rcpt, result_sha256="b" * 64)
        if not check_receipt(bad, raw, "a" * 40):
            print("FAIL receipt-hash-mismatch accepted"); failed += 1
        atlas = {"schema_version": 1, "images": {"win25": {
            "restricted_privileges": [
                {"name": "SeChangeNotifyPrivilege",
                 "state": "Enabled"}],
            "image_versions": ["20261201.1"],
            "provenance": "selftest n=1 repeatability-only"}}}
        if check_atlas(atlas, _good()):
            print("FAIL atlas-good rejected"); failed += 1
        drift = _good()
        drift["token"]["restricted_privileges"].append(
            {"name": "SeShutdownPrivilege", "state": "Disabled"})
        if not check_atlas(atlas, drift):
            print("FAIL atlas-drift accepted"); failed += 1
        unknown = _good(); unknown["runner"]["image_os"] = "win99"
        if not check_atlas(atlas, unknown):
            print("FAIL atlas-unknown-image accepted"); failed += 1
        print(f"windows-probe-check selftest "
              f"{'PASS' if failed == 0 else 'FAIL'} {len(cases)-failed}/{len(cases)}")
        return 1 if failed else 0
    expect = None
    if "--expect-commit" in argv:
        i = argv.index("--expect-commit")
        expect = argv[i + 1] if i + 1 < len(argv) else None
        argv = argv[:i] + argv[i + 2:]
    # Council 230: pins must bind the actual checkout files, not literals.
    for flag, pin in (("--manifest", MANIFEST_PIN), ("--cards", CARDS_PIN)):
        if flag in argv:
            i = argv.index(flag)
            path = argv[i + 1] if i + 1 < len(argv) else None
            argv = argv[:i] + argv[i + 2:]
            try:
                doc = json.load(open(path, encoding="utf-8"))
                canon = hashlib.sha256(json.dumps(
                    doc, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
            except Exception as e:
                print(f"FAIL {flag} unreadable (fail-closed):", type(e).__name__)
                return 1
            if canon != pin:
                print(f"FAIL {flag} file does not match pinned hash")
                return 1
    receipt_path = None
    if "--receipt" in argv:
        i = argv.index("--receipt")
        receipt_path = argv[i + 1] if i + 1 < len(argv) else None
        argv = argv[:i] + argv[i + 2:]
    atlas_path = None
    if "--atlas" in argv:
        i = argv.index("--atlas")
        atlas_path = argv[i + 1] if i + 1 < len(argv) else None
        argv = argv[:i] + argv[i + 2:]
    if len(argv) != 2:
        print("usage: check_windows_probe.py <result.json> [--expect-commit SHA] [--manifest M] [--cards C] [--receipt R] [--atlas A]")
        return 2
    try:
        raw = open(argv[1], "rb").read()
        result = json.loads(raw.decode("utf-8-sig"))
    except (OSError, ValueError) as e:
        print("FAIL unreadable result (fail-closed):", type(e).__name__)
        return 1
    errors = check(result)
    if expect is not None and result.get("commit_sha") != expect:
        errors.append("commit_sha != expected head (stale evidence)")
    if receipt_path is not None:
        try:
            receipt = json.load(open(receipt_path, encoding="utf-8-sig"))
        except Exception as e:
            errors.append(f"receipt unreadable (fail-closed): {type(e).__name__}")
        else:
            errors += check_receipt(receipt, raw, expect)
            r = result.get("runner") if isinstance(result, dict) else None
            if isinstance(result, dict) and \
                    receipt.get("run_nonce") != result.get("evidence_nonce"):
                errors.append("receipt run_nonce != result evidence_nonce")
            if isinstance(r, dict) and (
                    receipt.get("runner_image_os") != r.get("image_os") or
                    receipt.get("runner_image_version") !=
                    r.get("image_version")):
                errors.append("receipt runner image != result runner image")
    if atlas_path is not None:
        try:
            atlas = json.load(open(atlas_path, encoding="utf-8-sig"))
        except Exception as e:
            errors.append(f"atlas unreadable (fail-closed): {type(e).__name__}")
        else:
            errors += check_atlas(atlas, result)
    for e in errors:
        print("FAIL", e)
    print("PASS windows-probe re-derived (probe only, no cell claimed)"
          if not errors else f"FAIL {len(errors)} error(s)")
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
