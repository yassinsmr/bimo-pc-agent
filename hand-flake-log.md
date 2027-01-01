# Hand flake log (council 46, ideas 2+3: env fingerprint + flake log, one mechanism)

One line per hand run, appended automatically by windows-hand.yml. The environment fingerprint lives in hand-self-test.json (nv_fingerprint); this log is the time series.

RULE (executor idea): two flakes on the same phase in one week = mandatory investigation before any new hand change.
STOP CLAUSE (council 46 cond. 4): a run failing 8.1 with cancel-cap-tree-alive (live tree after the cancel cap — the run-1 pattern) drops the split approval to (c) automatically, no new council. The trigger is recorded here as a STOP-CLAUSE-TRIGGERED marker file.

Backfilled from the dev log (cycle 100; values read from evidence/split-c100/*.json):
| 1 | fail | inconclusive | cancel-cap-tree-alive | 5004 |  | (run 1: cancel hit the 5000 ms cap, tree alive, ui_calls 0, return null) |
| 2 | pass | pass |  | 1572 | 1602 | (run 2: green on the same commit, no change) |

| run | verdict | 8.1 | cancel_failure_kind | cancel_ms | return_code | runner |
|-----|---------|-----|----------------------|-----------|-------------|--------|
| 61 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000000950 |
| 62 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000000955 |
| 63 | pass | pass |  | 1529 | 1602 | GitHub Actions 1000000959 |
| 64 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000000963 |
| 65 | pass | pass |  | 1234 | 1602 | GitHub Actions 1000000964 |
| 66 | pass | pass |  | 1076 | 1602 | GitHub Actions 1000000965 |

FLAKE/RUN RULE 216-v1 (council 216, predeclared cycle 399; computable form council 218): every run counts; clean = verdict pass + 8.1 pass + precondition not msiserver-unknown; closure needs two consecutive clean runs on the exact same SHA (sha= column, checked by scripts/check-flake-rule.py); any fail/inconclusive/not-clean resets the count; ambient/msiserver precondition classifies, never converts a fail to a pass; a dispatch rerun needs its purpose recorded before launch; a pass after a fail starts the count at one; same failure signature (verdict|8.1|cancel_failure_kind) twice in one week requires investigation before any new hand change.

| run | verdict | 8.1 | cancel_failure_kind | cancel_ms | return_code | runner | msiserver_pre | msiserver_after | rule | sha | date |
|-----|---------|-----|----------------------|-----------|-------------|--------|---------------|-----------------|------|-----|------|
| 67 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000000967 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=aded6ed096ab262585fd9aeb65e539fc6086a291 | date=2026-12-13T23:33:58Z |
| 68 | pass | pass |  | 1454 | 1602 | GitHub Actions 1000000974 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=d049f08696bd7a74db9a3e9edec68f38e4adbcd0 | date=2026-12-14T00:23:41Z |
| 69 | pass | pass |  | 2295 | 1602 | GitHub Actions 1000000978 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=1cab3f99f156da8011c74a85b35545c0a4697d75 | date=2026-12-14T02:23:30Z |
| 70 | pass | pass |  | 1276 | 1602 | GitHub Actions 1000000990 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=fade844f2fb2be47810cf2dff9fd5fe8b4f38d8d | date=2026-12-14T03:23:38Z |
| 72 | pass | pass |  | 2733 | 1602 | GitHub Actions 1000001051 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=0c7f9511f4c3f28d65b8865def07b6e7ae6b9827 | date=2026-12-14T13:46:12Z |
| 73 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000001121 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=2c93b316b7f7b412c91d8723bbb89f2bda9f9ed8 | date=2026-12-14T22:28:58Z |
| 75 | fail | pass |  | 2932 | 1602 | GitHub Actions 1000001157 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=0d460a5802293be7c15374466f06630609cbf3df | date=2026-12-15T01:39:01Z |
| 76 | pass | pass |  | 1634 | 1602 | GitHub Actions 1000001196 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=f9a753700dac87de3298ab78fefcfdbcbb5d2239 | date=2026-12-15T04:28:07Z |
| 77 | pass | pass |  | 1778 | 1602 | GitHub Actions 1000001254 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=e7c2590f9443b985c5295733ea1e7cb79d08a437 | date=2026-12-15T08:32:08Z |
| 78 | pass | pass |  | 1359 | 1602 | GitHub Actions 1000001269 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=11e889153127036bb36f15ec8272e7d4a263b672 | date=2026-12-15T08:37:50Z |
| 79 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000001282 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=ffdad37ad6a4890e19d91dce12207be2219d26ad | date=2026-12-15T09:29:11Z |
| 80 | pass | pass |  | 2566 | 1602 | GitHub Actions 1000001287 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=d540213cb760e994ef6cb0bb211da948df840b63 | date=2026-12-15T09:32:09Z |
| 81 | pass | pass |  | 1737 | 1602 | GitHub Actions 1000001303 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=8a268033891482a098dfe98c99925621531f4c28 | date=2026-12-15T10:25:48Z |
| 82 | pass | pass |  | 3140 | 1602 | GitHub Actions 1000001350 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=6e46cfe9248ad45f7f3f3de48d2e86c8e17d5250 | date=2026-12-15T13:27:01Z |
| 83 | pass | pass |  | 2263 | 1602 | GitHub Actions 1000001362 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=89fd97d45d5f892e03e80d82d1a8116f60f67807 | date=2026-12-15T13:31:13Z |
| 84 | pass | pass |  | 1913 | 1602 | GitHub Actions 1000001374 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=ada993718879eb4ae3a1bafb99613ecaff5cc970 | date=2026-12-15T14:26:48Z |
| 85 | pass | pass |  | 1541 | 1602 | GitHub Actions 1000001384 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=2a75311491d00b9ad8f2fb7a15fb5c5fb149cb14 | date=2026-12-15T14:31:06Z |
| 86 | pass | pass |  | 3160 | 1602 | GitHub Actions 1000001445 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=d6142660befd925751ef79d10dcd5863d383ad28 | date=2026-12-15T21:24:24Z |
| 91 | pass | pass |  | 2023 | 1602 | GitHub Actions 1000001663 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=4ec76c1fec56ea967fa9a3543831ea9bca7b9330 | date=2026-12-16T15:25:06Z |
| 92 | pass | pass |  | 1316 | 1602 | GitHub Actions 1000001668 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=f5506ca82a2b9ff1302d294e7b441487b1ef0570 | date=2026-12-16T15:31:03Z |
| 93 | pass | pass |  | 2052 | 1602 | GitHub Actions 1000001682 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=c29d1b4cea3752acac2aa852d20d16fa89b60def | date=2026-12-16T16:22:44Z |
| 94 | pass | pass |  | 3256 | 1602 | GitHub Actions 1000001693 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=128cfc791f99906cd989c212f3aea9e50195600e | date=2026-12-16T16:29:31Z |
| 95 | pass | pass |  | 2668 | 1602 | GitHub Actions 1000001699 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=ca91313af71f69fc3de6744fe5b0cfc9dffae288 | date=2026-12-16T17:25:31Z |
| 96 | pass | pass |  | 1725 | 1602 | GitHub Actions 1000001709 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=3c52bc06207426db69cc357b01bf7bddc1f8bb38 | date=2026-12-16T17:28:51Z |
| 97 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000001732 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=ed56e00edcb9196b7ce38cdc512c0ff8b9bb6bdd | date=2026-12-16T19:27:02Z |
| 99 | pass | pass |  | 1402 | 1602 | GitHub Actions 1000001752 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=26b1c375ae566e361f1ec21f86bd30436af424a5 | date=2026-12-16T20:28:45Z |
| 100 | pass | pass |  | 2040 | 1602 | GitHub Actions 1000001848 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=4208d07b0b92a4bf09a6a74bbce10b5c1d776696 | date=2026-12-17T04:25:35Z | sig=none |
| 101 | inconclusive | inconclusive | cancel-cap-tree-alive | 5016 |  | GitHub Actions 1000001858 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=62aeb359abcfa62d7323a48f863db1f706caccef | date=2026-12-17T04:32:30Z | sig=1673e694468bce60+run-self-test |
| 102 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000001870 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=7fa7bf7fa6c77229e002e52282bc0b655cdef5b6 | date=2026-12-17T05:27:13Z | sig=1673e694468bce60+run-self-test |
| 103 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000001877 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=f79b4093b287a3fc589a4a991b39c005dbeea727 | date=2026-12-17T05:29:42Z | sig=1673e694468bce60+run-self-test |
| 104 | unknown | unknown | early-no-json |  |  | GitHub Actions 1000001889 | pre=msiserver-unknown | after=msiserver-unknown | rule=216-v1 | sha=50f69928b86d9cd22dceed8f18ee265a6dfa5368 | date=2026-12-17T06:24:48Z | sig=693022b05f79ea13+lifecycle-invariants,ordering-pin,vlc-constants-check |
| 105 | unknown | unknown | early-no-json |  |  | GitHub Actions 1000001896 | pre=msiserver-unknown | after=msiserver-unknown | rule=216-v1 | sha=dd26986cac8520a7f9a58f811fec827bad564228 | date=2026-12-17T06:28:15Z | sig=693022b05f79ea13+lifecycle-invariants,ordering-pin,vlc-constants-check |
| 106 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000001904 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=4ac821519c47b901ae35344232b3e3ddf320cd6f | date=2026-12-17T07:28:11Z | sig=1673e694468bce60+run-self-test |
| 107 | fail | fail | handler-never-fired | 0 |  | GitHub Actions 1000001918 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=51fcb3ea091d66e800babe7a1ebf98d58f460bc9 | date=2026-12-17T07:32:56Z | sig=1673e694468bce60+run-self-test |
| 108 | pass | pass |  | 2012 | 1602 | GitHub Actions 1000001923 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=d73294bae2ebd14ae7e43bd2a1d08dba129a79c9 | date=2026-12-17T08:30:00Z | sig=none |
| 109 | pass | pass |  | 2803 | 1602 | GitHub Actions 1000001935 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=9e3deed99e68cadcb6b9f45b9f5bdd2a113de22c | date=2026-12-17T08:36:33Z | sig=none |
| 110 | pass | pass |  | 1276 | 1602 | GitHub Actions 1000001945 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=81e58634a124bb19b019a3fbc5ce2906e4fe599a | date=2026-12-17T09:28:24Z | sig=none |
| 111 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000001959 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=22173f832b4428ec4e70ca5de9a0d372137efca3 | date=2026-12-17T09:32:03Z | sig=1673e694468bce60+run-self-test |
| 112 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000001969 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=137deb23d40e0caac748876dc5370fa089ea98a6 | date=2026-12-17T11:31:24Z | sig=1673e694468bce60+run-self-test |
| 113 | pass | pass |  | 1637 | 1602 | GitHub Actions 1000002044 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=76af3e50d9dd5f71a5b68deb08395415db54976a | date=2026-12-18T08:27:58Z | sig=none |
| 114 | pass | pass |  | 1344 | 1602 | GitHub Actions 1000002085 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=27020a95899bd0f85ec9037bbe27e7ae66041700 | date=2026-12-18T14:25:45Z | sig=none |
| 115 | pass | pass |  | 1574 | 1602 | GitHub Actions 1000002115 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=38cecf5033d446d5bb39c8ada6701f3d432bdb4a | date=2026-12-18T18:27:17Z | sig=none |
| 116 | inconclusive | inconclusive |  | 0 |  | GitHub Actions 1000002127 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=5e9e4255401656e0b0cd9a34fb03f87f8040a8e2 | date=2026-12-18T19:28:24Z | sig=1673e694468bce60+run-self-test |
| 117 | pass | pass |  | 3774 | 1602 | GitHub Actions 1000002134 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=a2b0640583e3b03cd72881c19e2ac9a1c42a9d22 | date=2026-12-18T21:23:16Z | sig=none |
| 118 | pass | pass |  | 2166 | 1602 | GitHub Actions 1000002148 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=83f85ba8373fde381f333e5932d8e5c233ba3b70 | date=2026-12-18T21:25:43Z | sig=none |
| 119 | pass | pass |  | 1191 | 1602 | GitHub Actions 1000002159 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=dd8bfa01b003de0bba02e413f731f59de81e5346 | date=2026-12-18T22:41:36Z | sig=none |
| 120 | pass | pass |  | 2039 | 1602 | GitHub Actions 1000002168 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=aa808d4dd0f9dea56c5c14ffbfec6d25ac21af85 | date=2026-12-18T23:36:51Z | sig=none |
| 121 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002175 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=97021b8c602c14cfa4d1944ca94a4aba8b24b181 | date=2026-12-19T00:29:16Z | sig=1673e694468bce60+run-self-test |
| 122 | pass | pass |  | 1707 | 1602 | GitHub Actions 1000002184 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=73b87ca80af1db3dd99accc6b5264a59406d0d47 | date=2026-12-19T01:28:26Z | sig=none |
| 123 | pass | pass |  | 1751 | 1602 | GitHub Actions 1000002193 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=61388e18fe62e6ee76ea51e6be40032fa7d3e697 | date=2026-12-19T02:30:15Z | sig=none |
| 124 | pass | pass |  | 2060 | 1602 | GitHub Actions 1000002210 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=27058e2124164b6ed1499c23c74d7ff9b7648810 | date=2026-12-19T03:28:13Z | sig=none |
| 125 | fail | inconclusive | cancel-cap-tree-alive | 5020 |  | GitHub Actions 1000002214 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=60d002a300cd55a1fa11aa330ccc987afad79bf9 | date=2026-12-19T04:28:35Z | sig=1673e694468bce60+run-self-test |
| 126 | pass | pass |  | 1717 | 1602 | GitHub Actions 1000002222 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=9ca1b559b0e540e46c7c05d86ce518ed71d7777d | date=2026-12-19T06:23:37Z | sig=none |
| 127 | pass | pass |  | 2568 | 1602 | GitHub Actions 1000002232 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=8e2f2bbe65ccd70059e73bc763600e0fc736f4cc | date=2026-12-19T07:25:28Z | sig=none |
| 128 | fail | pass |  | 1573 | 1602 | GitHub Actions 1000002249 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=733b02d839d999c06d04cb21549891e85310429f | date=2026-12-19T07:32:06Z | sig=1673e694468bce60+run-self-test |
| 129 | pass | pass |  | 2002 | 1602 | GitHub Actions 1000002257 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=ae796a41f9df0399d5b8441d427c1cde4404a247 | date=2026-12-19T09:23:41Z | sig=none |
| 130 | pass | pass |  | 4228 | 1602 | GitHub Actions 1000002263 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=5add34146c6f2647b4d9c7bec2ce1a2c7870bcfd | date=2026-12-19T09:31:05Z | sig=none |
| 131 | pass | pass |  | 2410 | 1602 | GitHub Actions 1000002276 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=daa34340055439c6b65fa339266775c9fbec703e | date=2026-12-19T11:24:14Z | sig=none |
| 132 | pass | pass |  | 4042 | 1602 | GitHub Actions 1000002282 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=aac932f1afb1657df83460c1c5398cd0286ae184 | date=2026-12-19T11:26:13Z | sig=none |
| 133 | fail | inconclusive | cancel-cap-tree-alive | 5004 |  | GitHub Actions 1000002295 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=185c58d9d413d759e0d5606fc7d708acd1e88e05 | date=2026-12-19T12:24:31Z | sig=1673e694468bce60+run-self-test |
| 134 | pass | pass |  | 3056 | 1602 | GitHub Actions 1000002305 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=57ca0c85a13438ccb575ddd5d2f6e85e6d17f312 | date=2026-12-19T14:24:24Z | sig=none |
| 135 | pass | pass |  | 1563 | 1602 | GitHub Actions 1000002314 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=68ef92a95c69cfe55e7466d5aa93ad67126c4536 | date=2026-12-19T14:24:43Z | sig=none |
| 136 | pass | pass |  | 4081 | 1602 | GitHub Actions 1000002322 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=18a7bf9693086a7579f060be1dce11855f27a302 | date=2026-12-19T15:25:42Z | sig=none |
| 137 | fail | inconclusive |  | 0 |  | GitHub Actions 1000002340 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=2ad6efb1b6a782ecacfacb9471a19316194338bc | date=2026-12-19T16:27:35Z | sig=1673e694468bce60+run-self-test |
| 138 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002350 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=31ae86a7bfaf6a63dadc377c6fc0ee294d85e86a | date=2026-12-19T18:30:13Z | sig=1673e694468bce60+run-self-test |
| 139 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002358 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=0df044c7a0e3f5c36eb4c47a60a08bdb407fb2a5 | date=2026-12-19T18:45:10Z | sig=1673e694468bce60+run-self-test |
| 140 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002365 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=1c278dc2272c3ec3071e9f3ba9d4340202dc5837 | date=2026-12-19T20:25:35Z | sig=1673e694468bce60+run-self-test |
| 141 | pass | pass |  | 1623 | 1602 | GitHub Actions 1000002379 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=d38717e4894aefaa5fcbe8b6a9ccaff630e9ec3e | date=2026-12-19T20:36:42Z | sig=none |
| 142 | pass | pass |  | 1727 | 1602 | GitHub Actions 1000002383 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=c14c7e94aabec0085e9ad4bcf7a987c59e080c78 | date=2026-12-19T23:24:09Z | sig=none |
| 143 | pass | pass |  | 1419 | 1602 | GitHub Actions 1000002392 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=dfaa86621230455380fc7ad65a06b068f2e51f28 | date=2026-12-19T23:36:59Z | sig=none |
| 144 | pass | pass |  | 2230 | 1602 | GitHub Actions 1000002405 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=d84577a133c5d93cd8d2ad1832d76bcbdafe49ce | date=2026-12-20T00:26:23Z | sig=none |
| 145 | inconclusive | inconclusive | cancel-cap-tree-alive | 5011 |  | GitHub Actions 1000002415 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=92c9b450f16393a86ebf621d1043c5c8a6f3adc5 | date=2026-12-20T01:27:35Z | sig=1673e694468bce60+run-self-test |
| 146 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002430 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=e38a8618dcca49d7cfada117fc9d5b37936f1b36 | date=2026-12-20T02:30:17Z | sig=1673e694468bce60+run-self-test |
| 147 | inconclusive | inconclusive | cancel-cap-tree-alive | 5003 |  | GitHub Actions 1000002433 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=cb4bf301b389d451cfbba0275b64d697f1ec3de9 | date=2026-12-20T03:25:33Z | sig=1673e694468bce60+run-self-test |
| 148 | pass | pass |  | 2231 | 1602 | GitHub Actions 1000002443 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=c17834c1828a4341998a307f6bf662b7fb1338c7 | date=2026-12-20T04:35:58Z | sig=none |
| 149 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002457 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=a14fa7e21d9568ea9c1abe1471508904d5e5ee82 | date=2026-12-20T06:24:32Z | sig=1673e694468bce60+run-self-test |
| 150 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002466 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=0d1b8d84a9982600a26f64d3f92fa444a239050f | date=2026-12-20T06:32:56Z | sig=1673e694468bce60+run-self-test |
| 151 | inconclusive | inconclusive | cancel-cap-tree-alive | 5006 |  | GitHub Actions 1000002475 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=05dc48d3aeccccf0ea8b3c8d5340ffb6d0810756 | date=2026-12-20T08:35:34Z | sig=1673e694468bce60+run-self-test |
| 152 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002485 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=9c4ed03e27c6c1d0a293a6fe73fb87f18ea4e826 | date=2026-12-20T09:28:24Z | sig=1673e694468bce60+run-self-test |
| 153 | pass | pass |  | 1577 | 1602 | GitHub Actions 1000002494 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=316910369b835b190e969bb308da403c78a516dd | date=2026-12-20T10:25:07Z | sig=none |
| 154 | fail | fail | prepare-blocked | 0 |  | GitHub Actions 1000002508 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=e7145391c3d9eef5c4c04ee62236954e75f52693 | date=2026-12-20T11:26:52Z | sig=1673e694468bce60+run-self-test |
| 155 | pass | pass |  | 1601 | 1602 | GitHub Actions 1000002519 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=a86fd99cbef9a4eda1ca0c373e8f5c46092e018f | date=2026-12-20T12:30:39Z | sig=none |
| 156 | pass | pass |  | 1166 | 1602 | GitHub Actions 1000002556 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=88ad998f7c2a81fe49362c18dc458f78bf80180f | date=2026-12-20T14:58:35Z | sig=none |
| 157 | fail | pass |  | 1841 | 1602 | GitHub Actions 1000003357 | pre=msiserver-stopped | after=msiexec-present | rule=216-v1 | sha=0f600b5fe53c17aa9e78cd35029b5e3b06afe021 | date=2027-01-01T18:47:54Z | sig=1673e694468bce60+run-self-test |
