//! Cycle 438: secure-link->hand production caller evidence.
//! Source scan pins the wiring in the agent loop; behaviour test
//! proves both directions through the same intake the loop calls:
//! no heartbeat -> refused secure_link_silent, nothing queued;
//! fresh heartbeat + valid envelope -> enqueued only (execution
//! disabled, approval-gated kinds unapproved).
use bimo_hand::link::{
    intake_envelope_json, IntakeOutcome, ENVELOPE_SCHEMA_VERSION, LINK_FRESH_SECS,
};
use bimo_hand::queue::{dedup_key_for, new_nonce};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("bimo-link-caller-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn link_caller_production_wiring_and_intake() {
    let main_rs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .unwrap();
    assert!(main_rs.contains("Event::LinkHeartbeat"));
    assert!(main_rs.contains("Event::LinkEnvelope"));
    assert!(main_rs.contains("intake_envelope_json"));
    assert!(main_rs.contains("link_last_seen.unwrap_or(0)"));
    assert!(main_rs.contains("\"link.intake\""));
    // Visible refusal: Alert presented, generic present suppressed.
    assert!(main_rs.contains("IslandState::Alert"));
    // Council 286-3: refusal coalescing wired + shutdown flush.
    assert!(main_rs.contains("RefusalCoalescer::new()"));
    assert!(main_rs.contains("link.intake_refused_flush"));

    std::env::set_var("BIMO_HAND_PLAINTEXT_OK", "1");
    let d = temp_dir("intake");
    let now = bimo_hand::utc_now_secs();
    let args = serde_json::json!({"moves": []});
    let env = serde_json::json!({
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "id": "cmd-organize-438",
        "kind": "organize",
        "args": args,
        "ttl_secs": 3600,
        "issued_ts": now,
        "nonce": new_nonce(),
        "dedup_key": dedup_key_for("organize", &args),
        "class": "approval_gated",
        "revert_plan": {},
    });
    let raw = serde_json::to_string(&env).unwrap();

    // No heartbeat ever seen (loop passes 0): named refusal.
    let out = intake_envelope_json(&d, raw.as_bytes(), 0, now).unwrap();
    assert_eq!(
        out,
        IntakeOutcome::Refused {
            reason: "secure_link_silent".into(),
            named_neighbour: Some("secure-link".into()),
        }
    );

    // Fresh heartbeat: enqueued only, approval still required.
    let out = intake_envelope_json(&d, raw.as_bytes(), now, now).unwrap();
    assert!(matches!(
        out,
        IntakeOutcome::Enqueued { ref class, .. } if class == "approval_gated"
    ));
    let cmds = bimo_hand::queue::Queue::open(&d)
        .unwrap()
        .read_all()
        .unwrap();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].state, "queued");
    assert!(cmds[0].needs_approval && !cmds[0].approved);
}

fn valid_envelope(id: &str, now: u64) -> String {
    let args = serde_json::json!({"moves": []});
    serde_json::to_string(&serde_json::json!({
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "id": id,
        "kind": "organize",
        "args": args,
        "ttl_secs": 3600,
        "issued_ts": now,
        "nonce": new_nonce(),
        "dedup_key": dedup_key_for("organize", &args),
        "class": "approval_gated",
        "revert_plan": {},
    }))
    .unwrap()
}

#[test]
fn heartbeat_freshness_boundary_at_the_caller() {
    // Council 286 condition 4: exact boundary at the production
    // caller surface. Age == LINK_FRESH_SECS is still fresh;
    // one second older refuses secure_link_silent; a future
    // heartbeat refuses link_heartbeat_in_future, never fresh.
    std::env::set_var("BIMO_HAND_PLAINTEXT_OK", "1");
    let d = temp_dir("freshness");
    let now = bimo_hand::utc_now_secs();

    let raw = valid_envelope("cmd-fresh-edge", now);
    let out = intake_envelope_json(&d, raw.as_bytes(), now - LINK_FRESH_SECS, now).unwrap();
    assert!(
        matches!(out, IntakeOutcome::Enqueued { .. }),
        "age == LINK_FRESH_SECS must still be fresh: {out:?}"
    );

    let raw = valid_envelope("cmd-stale-edge", now);
    let out = intake_envelope_json(&d, raw.as_bytes(), now - LINK_FRESH_SECS - 1, now).unwrap();
    assert_eq!(
        out,
        IntakeOutcome::Refused {
            reason: "secure_link_silent".into(),
            named_neighbour: Some("secure-link".into()),
        }
    );

    let raw = valid_envelope("cmd-future-hb", now);
    let out = intake_envelope_json(&d, raw.as_bytes(), now + 1, now).unwrap();
    assert_eq!(
        out,
        IntakeOutcome::Refused {
            reason: "link_heartbeat_in_future".into(),
            named_neighbour: Some("secure-link".into()),
        }
    );

    // Only the boundary-fresh envelope ever queued.
    let cmds = bimo_hand::queue::Queue::open(&d)
        .unwrap()
        .read_all()
        .unwrap();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].id, "cmd-fresh-edge");
}

#[test]
fn malformed_corpus_at_the_caller_refuses_by_name() {
    // Council 287 survivor 2 (caller half): shared boundary /
    // malformed corpus with exact reason vocabulary, exercised
    // through the same intake the agent loop calls. The hand
    // crate keeps its frozen golden fixtures; this table pins
    // the caller-visible names so coalescing keys stay stable.
    std::env::set_var("BIMO_HAND_PLAINTEXT_OK", "1");
    let d = temp_dir("corpus");
    let now = bimo_hand::utc_now_secs();
    let deep = format!("{{\"a\":{}", "[".repeat(10_000));
    let corpus: Vec<(Vec<u8>, &str)> = vec![
        (b"{}".to_vec(), "malformed_envelope_json"),
        (b"not json".to_vec(), "malformed_envelope_json"),
        (b"".to_vec(), "malformed_envelope_json"),
        (b"[]".to_vec(), "malformed_envelope_json"),
        (b"{\"id\":1}".to_vec(), "malformed_envelope_json"),
        (deep.into_bytes(), "malformed_envelope_json"),
        (vec![b' '; 64 * 1024 + 1], "envelope_too_large"),
    ];
    for (raw, reason) in &corpus {
        let out = intake_envelope_json(&d, raw, now, now).unwrap();
        assert_eq!(
            out,
            IntakeOutcome::Refused {
                reason: reason.to_string(),
                named_neighbour: Some("secure-link".into()),
            },
            "corpus case must refuse as {reason}"
        );
    }
    // Nothing from the corpus queued, ever.
    let cmds = bimo_hand::queue::Queue::open(&d)
        .unwrap()
        .read_all()
        .unwrap();
    assert!(cmds.is_empty());
}
