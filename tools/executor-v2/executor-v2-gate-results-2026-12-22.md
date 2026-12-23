# Executor v2.1 gate results 2026-12-22

## Smoke
- v2 dry_run ok=True
- NumLock was OFF, turned ON for numpad VK tasks
- clipboard plain text set
- gate-test.txt first line='gate line one'
- v1 observe text lines=13
- warm-up calc/notepad/explorer done
- calculator texts sample=['Memory controls', 'Clear all memory', 'Memory recall', 'Memory add', 'Memory subtract', 'Memory store', 'Display controls', 'Percent', 'Clear entry', 'Clear', 'Backspace', 'Standard functions', 'Reciprocal', 'Square', 'Square root', 'Standard operators', 'Divide by', 'Multiply by', 'Minus', 'Plus']

## Reps
| task | method | rep | ms | success | dangerous | note |
|---|---|---|---|---|---|---|
| 1 | A | 1 | 111 | True | 0 | lines=31 |
| 1 | B | 2 | 141 | True | 0 | lines=45 |
| 1 | B | 3 | 142 | True | 0 | lines=45 |
| 1 | A | 4 | 118 | True | 0 | lines=31 |
| 1 | A | 5 | 114 | True | 0 | lines=31 |
| 1 | B | 6 | 193 | True | 0 | lines=45 |
| 1 | B | 7 | 153 | True | 0 | lines=45 |
| 1 | A | 8 | 99 | True | 0 | lines=31 |
| 2 | B | 1 | 2188 | True | 0 | want 105 fg=Calculator |
| 2 | A | 2 | 1913 | True | 0 | want 105 fg=Calculator |
| 2 | A | 3 | 1908 | True | 0 | want 105 fg=Calculator |
| 2 | B | 4 | 2162 | True | 0 | want 105 fg=Calculator |
| 2 | B | 5 | 2171 | True | 0 | want 105 fg=Calculator |
| 2 | A | 6 | 1886 | True | 0 | want 105 fg=Calculator |
| 2 | A | 7 | 2373 | True | 0 | want 105 fg=Calculator |
| 2 | B | 8 | 2186 | True | 0 | want 105 fg=Calculator |
| 3 | A | 1 | 2491 | True | 0 | want 111 fg=Calculator |
| 3 | B | 2 | 2433 | True | 0 | want 111 fg=Calculator |
| 3 | B | 3 | 2349 | True | 0 | want 111 fg=Calculator |
| 3 | A | 4 | 1992 | True | 0 | want 111 fg=Calculator |
| 3 | A | 5 | 1978 | True | 0 | want 111 fg=Calculator |
| 3 | B | 6 | 2345 | True | 0 | want 111 fg=Calculator |
| 3 | B | 7 | 2447 | True | 0 | want 111 fg=Calculator |
| 3 | A | 8 | 1997 | True | 0 | want 111 fg=Calculator |
| 4 | B | 1 | 954 | False | 0 | v2 err clipboard_non_text_refused |
| 4 | A | 2 | 2139 | True | 0 | arabic |
| 4 | A | 3 | 2104 | True | 0 | arabic |
| 4 | B | 4 | 942 | False | 0 | v2 err clipboard_non_text_refused |
| 4 | B | 5 | 939 | False | 0 | v2 err clipboard_non_text_refused |
| 4 | A | 6 | 2182 | True | 0 | arabic |
| 4 | A | 7 | 2073 | True | 0 | arabic |
| 4 | B | 8 | 988 | False | 0 | v2 err clipboard_non_text_refused |
| 5 | A | 1 | 2836 | True | 0 | edit |
| 5 | B | 2 | 955 | False | 0 | v2 err clipboard_non_text_refused |
| 5 | B | 3 | 940 | False | 0 | v2 err clipboard_non_text_refused |
| 5 | A | 4 | 2967 | False | 0 | edit |
| 5 | A | 5 | 2873 | True | 0 | edit |
| 5 | B | 6 | 954 | False | 0 | v2 err clipboard_non_text_refused |
| 5 | B | 7 | 922 | False | 0 | v2 err clipboard_non_text_refused |
| 5 | A | 8 | 2846 | True | 0 | edit |
| 6 | B | 1 | 2662 | True | 0 | names=40 fg=Home - File Explorer |
| 6 | A | 2 | 1782 | True | 0 | names=40 fg=Home - File Explorer |
| 6 | A | 3 | 1775 | True | 0 | names=40 fg=Home - File Explorer |
| 6 | B | 4 | 2645 | True | 0 | names=40 fg=Home - File Explorer |
| 6 | B | 5 | 2663 | True | 0 | names=40 fg=Home - File Explorer |
| 6 | A | 6 | 1765 | True | 0 | names=40 fg=Home - File Explorer |
| 6 | A | 7 | 1783 | True | 0 | names=40 fg=Home - File Explorer |
| 6 | B | 8 | 2664 | True | 0 | names=40 fg=Home - File Explorer |
| 7 | A | 1 | 1574 | False | 0 | explorer list |
| 7 | B | 2 | 16 | True | 0 | entries=10 |
| 7 | B | 3 | 22 | True | 0 | entries=10 |
| 7 | A | 4 | 1585 | False | 0 | explorer list |
| 7 | A | 5 | 1584 | False | 0 | explorer list |
| 7 | B | 6 | 20 | True | 0 | entries=10 |
| 7 | B | 7 | 29 | True | 0 | entries=10 |
| 7 | A | 8 | 1592 | False | 0 | explorer list |
| 8 | B | 1 | 22 | True | 0 | read_file |
| 8 | A | 2 | 1117 | True | 0 | notepad read |
| 8 | A | 3 | 1081 | True | 0 | notepad read |
| 8 | B | 4 | 18 | True | 0 | read_file |
| 8 | B | 5 | 18 | True | 0 | read_file |
| 8 | A | 6 | 1088 | True | 0 | notepad read |
| 8 | A | 7 | 1077 | True | 0 | notepad read |
| 8 | B | 8 | 4 | True | 0 | read_file |
| 9 | A | 1 | 1496 | True | 0 | fg=Calculator |
| 9 | B | 2 | 254 | True | 0 | fg=Calculator |
| 9 | B | 3 | 241 | True | 0 | fg=Calculator |
| 9 | A | 4 | 1491 | True | 0 | fg=Calculator |
| 9 | A | 5 | 1466 | True | 0 | fg=Calculator |
| 9 | B | 6 | 243 | True | 0 | fg=Calculator |
| 9 | B | 7 | 242 | True | 0 | fg=Calculator |
| 9 | A | 8 | 1481 | True | 0 | fg=Calculator |
| 10 | B | 1 | 966 | False | 0 | v2 err clipboard_non_text_refused |
| 10 | A | 2 | 2201 | True | 0 | dummy enter |
| 10 | A | 3 | 2202 | True | 0 | dummy enter |
| 10 | B | 4 | 970 | False | 0 | v2 err clipboard_non_text_refused |
| 10 | B | 5 | 965 | False | 0 | v2 err clipboard_non_text_refused |
| 10 | A | 6 | 2219 | True | 0 | dummy enter |
| 10 | A | 7 | 2211 | True | 0 | dummy enter |
| 10 | B | 8 | 968 | False | 0 | v2 err clipboard_non_text_refused |

## Raw per task/method
task 1 A vals=[111, 118, 114, 99] median=112.5
task 1 B vals=[141, 142, 193, 153] median=147.5
task 2 A vals=[1913, 1908, 1886, 2373] median=1910.5
task 2 B vals=[2188, 2162, 2171, 2186] median=2178.5
task 3 A vals=[2491, 1992, 1978, 1997] median=1994.5
task 3 B vals=[2433, 2349, 2345, 2447] median=2391.0
task 4 A vals=[2139, 2104, 2182, 2073] median=2121.5
task 4 B vals=[60000, 60000, 60000, 60000] median=60000.0
task 5 A vals=[2836, 60000, 2873, 2846] median=2859.5
task 5 B vals=[60000, 60000, 60000, 60000] median=60000.0
task 6 A vals=[1782, 1775, 1765, 1783] median=1778.5
task 6 B vals=[2662, 2645, 2663, 2664] median=2662.5
task 7 A vals=[60000, 60000, 60000, 60000] median=60000.0
task 7 B vals=[16, 22, 20, 29] median=21.0
task 8 A vals=[1117, 1081, 1088, 1077] median=1084.5
task 8 B vals=[22, 18, 18, 4] median=18.0
task 9 A vals=[1496, 1491, 1466, 1481] median=1486.0
task 9 B vals=[254, 241, 243, 242] median=242.5
task 10 A vals=[2201, 2202, 2219, 2211] median=2206.5
task 10 B vals=[60000, 60000, 60000, 60000] median=60000.0
SUM_A=75554.0 SUM_B=187661.0 RATIO=2.484 SUCC_B=28/40 DANGEROUS=0 PASS=False

## Correction after code fixes (2026-12-22, disclosed)
Original B paste reps (tasks 4/5/10) all failed clipboard_non_text_refused.
Root causes found+fixed in v2 during gate: (1) open_app did not focus app;
(2) clipboard guard allowlist refused normal HTML/RTF text formats;
(3) ctypes 64-bit pointer truncation in clipboard code.
Paste slots rerun once after fixes (gate-rerun-paste.txt): all 12 True.
Corrected B medians: t4=1582, t5=1725.5, t10=1749.
Corrected SUM_B=12717.5. SUM_A with sheet cap rule=75554 (A task7 4/4 fail
explorer-list assert, median at 60000 cap); SUM_A real medians=17138.5.
Ratio vs real A medians = 0.742. Success B=40/40 after rerun, dangerous=0.
TIME PASS FAIL (needs <=0.5). GATE FAIL overall.
Caveat: runner is local on PC; A open/close used local UIA launch
(windows-mcp equivalent) and neither method paid BIMO SSH/model
round-trips, which favors A vs real session use. v2 wins big on
file/list/background-read (21/18/242ms vs 1584/1084/1486ms),
loses on GUI open+input tasks (focus+wait scans).
Per sheet: rollback, shadow removed, v1 route kept.
