# Cycle 701 — scientific-notation absent canonicalization
Pre-fix proven: assert_absent laundered 500 vs 5e2, 1500 vs 1.5e3, 1000000 vs 1e6, 500 vs .5K/.5e3, 0.05 vs 5e-2; action -5e2 matched 5e2 (affix dropped on digit-letter-digit core).
Council light 3/3 adopt-with-conditions applied: absent-only canonicalization with significant-figure range (5e2=[450,550), 1e6 over-blocks recorded), exact integer/Fraction arithmetic, exponent cap, hard boundaries (5e/A5e2/5e2abc/1.5e3.4/0x5e2 not sci), known unit/magnitude composition (5e2DH/5e2K/5e1%), decimal comma, leading-dot .5/.5K, decimal-token encode, raw-token union, no version-context exemption. Action exact raw; sign/currency affixes bind sci cores.
Parked: hex, 5x10^2/superscript, fractions, comma-3-digit mantissa ambiguity.
Tests 251/251 direct. CI previous head d1df11e green 3/3 triggered workflows verified. Gate ratio 0.742 FAIL stands; re-gate on PC pending; execution disabled, shadow frozen.
