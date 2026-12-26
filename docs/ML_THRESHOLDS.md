# Threshold effects (descriptive only)

Written by `python -m nids train --describe-thresholds` for the time-split model of run `20261226-100326`, on that split's 578,866 test flows. **This test set was already used in run 2, so these numbers are descriptive:** the default threshold of 0.9 was fixed in [LIVE_SCORING.md](LIVE_SCORING.md) before they were computed, and it is not changed because of them. They show what a different `--ml-threshold` would have done on the 2017 test network; only your own traffic can show the false alarms on your network.

A flow is flagged when its attack probability (1 − probability of BENIGN) is at least the threshold. Reproduction check: with the run's own rule (most likely class), the saved model gives 1,570 false alarms on this test set.

| Threshold | Attacks flagged (recall) | False alarms | False-alarm rate |
|---:|---:|---:|---:|
| 0.5 | 0.9934 | 1,571 | 0.33 % |
| 0.7 | 0.9933 | 1,567 | 0.33 % |
| 0.9 | 0.9932 | 1,562 | 0.33 % |
| 0.95 | 0.9930 | 1,558 | 0.33 % |
| 0.99 | 0.9917 | 168 | 0.04 % |

## Recall by attack type

| Attack type | Test flows | t = 0.5 | t = 0.7 | t = 0.9 | t = 0.95 | t = 0.99 |
|---|---:|---:|---:|---:|---:|---:|
| Botnet | 221 | 1.0000 | 1.0000 | 0.9955 | 0.9955 | 0.9864 |
| DDoS | 28,544 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| DoS GoldenEye | 2,271 | 0.9947 | 0.9943 | 0.9934 | 0.9934 | 0.9877 |
| DoS Slowhttptest | 522 | 0.5824 | 0.5766 | 0.5728 | 0.5709 | 0.5709 |
| DoS Slowloris | 1,158 | 0.7142 | 0.7142 | 0.7142 | 0.7142 | 0.7142 |
| FTP-Patator | 1,192 | 0.9916 | 0.9916 | 0.9908 | 0.9908 | 0.9899 |
| Heartbleed (too few to measure) | 4 | 0.7500 | 0.7500 | 0.5000 | 0.5000 | 0.5000 |
| Infiltration (too few to measure) | 11 | 0.8182 | 0.8182 | 0.6364 | 0.6364 | 0.5455 |
| Infiltration - Portscan | 21,531 | 0.9998 | 0.9995 | 0.9993 | 0.9989 | 0.9967 |
| Portscan | 47,720 | 0.9985 | 0.9985 | 0.9985 | 0.9984 | 0.9968 |
| SSH-Patator | 889 | 0.9629 | 0.9629 | 0.9629 | 0.9629 | 0.9629 |
| Web Attack - Brute Force (too few to measure) | 22 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Web Attack - SQL Injection (too few to measure) | 4 | 0.5000 | 0.5000 | 0.5000 | 0.5000 | 0.0000 |
| Web Attack - XSS (too few to measure) | 6 | 0.8333 | 0.8333 | 0.8333 | 0.8333 | 0.8333 |
