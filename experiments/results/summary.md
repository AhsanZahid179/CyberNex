# SENTRY-NG experiment summary (mean ± sd)

| Scenario | Runs | Detected | FN | FP mitig. | Detection (s) | Mitigation (s) | Recovery (s) | Legit HTTP ok % | Legit HTTP p95 (ms) | Legit ping loss % | Ping RTT (ms) | Server rx (kbit/s) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A0_no_attack | 5 | 0 | 0 | 0 | — | — | — | 100.0 ± 0.0 | 1.96 ± 0.1 | 0.0 ± 0.0 | 0.07 ± 0.0 | 571.1 ± 0.54 |
| A_flood_no_enforcement | 5 | 5 | 0 | 0 | 2.31 ± 0.03 | — | 6.13 ± 0.44 | 100.0 ± 0.0 | 69.78 ± 0.06 | 0.0 ± 0.0 | 67.45 ± 0.04 | 10505.0 ± 6.3 |
| B_fixed_flood | 5 | 5 | 0 | 0 | 2.28 ± 0.02 | 4.29 ± 0.02 | 10.3 ± 0.01 | 100.0 ± 0.0 | 69.27 ± 0.15 | 0.0 ± 0.0 | 14.58 ± 0.05 | 2681.14 ± 12.9 |
| B_fixed_subthreshold | 5 | 0 | 5 | 0 | — | — | — | 100.0 ± 0.0 | 1.77 ± 0.07 | 0.0 ± 0.0 | 0.13 ± 0.01 | 6748.98 ± 3.99 |
| B_adaptive_subthreshold | 5 | 5 | 0 | 0 | 2.01 ± 0.47 | 4.03 ± 0.47 | 10.03 ± 0.48 | 100.0 ± 0.0 | 1.93 ± 0.09 | 0.0 ± 0.0 | 0.12 ± 0.02 | 1849.64 ± 144.28 |
