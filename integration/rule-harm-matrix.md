# Rule-to-harm trace matrix (Council 255 survivor S2, cycle 418)

Consumer: integration-law council. Source: integration/rule-manifest.json
(36 checker rules, Council 254). Each rule group maps to the named harm it
prevents; a rule with no named harm is a deletion candidate, and a harm
with no rule is a gap. This is paper traceability, not a new checker layer
(moratorium, Council 254).

| Harm | Rules (manifest wording, grouped) | If it fired for real |
|---|---|---|
| Execution enabled by default or by assignment | default not exec_enabled=false; default only in comment; execution enabled literal; enabled by assignment; exec_enabled value | Hand could act without the enablement gate |
| Enablement path escapes its gate | enable_execution not cfg(test\|self-test); defined !=1 time; must exist exactly once; called outside self-test binary; alias/re-export; reference outside executor/self-test; enabled_for_self_test not cfg-gated / reference outside enable/self-test; .store(true) on gate | A production caller reaches enablement |
| Feature/config injection enables self-test | default feature enables self-test; workspace feature unification; feature transitively enables self-test; enables bimo-hand self-test; .cargo/config injects cfg; RUSTFLAGS cfg injection; config enables execution token-free; workflow enables self-test; workflow --all-features; --all-features count bound | Build silently ships the test-only capability |
| Shadow lease minting unfreezes | production lease minting not disabled_shadow_only; production mint refusal missing; other minting value; behavioral mint-refusal test missing | Shadow approvals could be consumed as real |
| Brakes drill loses its compile assert | EXEC_ENABLED=false + compile assert missing | Drill binary could run enabled |
| Unscanned escape hatches | build.rs unclassified (fail closed); cfg_attr touching self-test; include!/#[path] escape unscanned; enable reference outside bimo-hand; bimo-hand Cargo.toml unparsable | Code the checker cannot see decides safety |
| Positive control rots | positive-control marker count != 1 | Absence-of-symbol evidence becomes meaningless |

Gaps named honestly: no rule here covers runtime behaviour on the real
device (arrival condition), guardian verdict quality, or island rendering;
those harms live in their own parts and are not claimed by this matrix.

## Council 256 conditions (cycle 418)
- Matrix frozen as-is; the three named gaps enter the product queue, not
  the rule queue. Within two cycles each rule group gets a last-caught-harm
  or false-alarm note, or its rules become deletion candidates.
- Grouping is coverage, not value; duplicates inside a harm are a deletion
  review item, not legitimacy.
