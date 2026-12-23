# Cycle 699 — signed/affixed numeric identity
Pre-fix proven: _text_identity("balance -500","balance 500") True both ways; رصيد -500 vs 500 True; +5/50%/$500 vs 500€/(500)/500- collapsed to bare.
Fix: affixed numeric tokens in _ordered_tokens (sign, percent, currency, paren, trailing minus; ambiguous ?500 for spaced sign/en-em dash/letter-hyphen; digit-hyphen-digit stays separator). Action exact; absent directional (bare finds variants, -500 finds (500)/500-, specific never bare/opposite); label identity uses affixed tokens. Council light 3/3 conditions applied.
Tests 249/249 direct. CI on previous head ee8b510 green 3/3 (Secret/Authenticity T1-T5/Integration). Gate ratio 0.742 FAIL stands; re-gate on PC pending; execution disabled, shadow frozen.
