//! Cycle 438: secure-link->hand production caller evidence.
//! Source scan pins the wiring in the agent loop; behaviour test
//! proves both directions through the same intake the loop calls:
//! no heartbeat -> refused secure_link_silent, nothing queued;
//! fresh heartbeat + valid envelope -> enqueued only (execution
//! disabled, approval-gated kinds unapproved).
use bimo_hand::link::{intake_envelope_json, IntakeOutcome, ENVELOPE_SCHEMA_VERSION};
use bimo_hand::queue::{dedup_key_for, new_nonce};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bimo-link-caller-{}-{}",
        tag,
        std::process::id()
    ));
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
