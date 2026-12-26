# Machine-learning results (CIC-IDS2017, corrected)

Written by `python -m nids train` on 2026-12-26 (run `20261226-100326`, plan version 2). The rules (rows removed, features, splits, model) were fixed beforehand in [TRAINING_PLAN.md](TRAINING_PLAN.md); changes are listed there under Changes, and run 1 (training diverged) is in [ML_RESULTS_RUN1.md](ML_RESULTS_RUN1.md). Every number below comes from this run; the full numbers, including confusion matrices, are in the run's JSON file (`models/`, not uploaded).

Data: 2,099,976 flows read; removed 11,979 "Attempted", 158,468 DoS Hulk and 5 with non-finite values; 1,929,524 kept in 15 classes. Model: HistGradientBoostingClassifier, seed 20261226. Versions: python 3.13.2, numpy 2.5.5, pandas 3.1.2, scikit-learn 1.10.0, joblib 1.6.0.

## Summary

| | Random split | Time split |
|---|---:|---:|
| Training flows | 1,350,666 | 1,350,658 |
| Test flows | 578,858 | 578,866 |
| Boosting rounds used | 150 | 90 |
| Training loss: start → lowest → end | 0.7062 → 0.0169 → 0.0169 | 0.7061 → 0.0171 → 0.0171 |
| Training diverged (end > lowest + 10 %) | no | no |
| Training time | 211 s | 116 s |
| Macro F1 | 0.9534 (15 classes) | 0.9091 (15 classes) |
| Accuracy | 99.29 % | 98.89 % |
| Attack vs benign: precision | 0.9998 | 0.9850 |
| Attack vs benign: recall | 0.9998 | 0.9934 |
| Attack vs benign: F1 | 0.9998 | 0.9892 |
| False-alarm rate (benign flows flagged) | 0.00 % (18 of 474,769) | 0.33 % (1,570 of 474,771) |
| Test flows whose exact features occur in training | 126,823 (21.91 %) | 125,390 (21.66 %) |
| Unseen test flows only: macro F1 | 0.9622 | 0.8843 |
| Unseen test flows only: false-alarm rate | 0.00 % | 0.38 % |

Macro F1 averages over the classes present in each test set.

## Per class: random split

| Class | Test flows | Precision | Recall | F1 | Unseen test flows | Unseen recall |
|---|---:|---:|---:|---:|---:|---:|
| BENIGN | 474,769 | 1.0000 | 1.0000 | 1.0000 | 415,809 | 1.0000 |
| Botnet | 221 | 1.0000 | 0.9955 | 0.9977 | 221 | 0.9955 |
| DDoS | 28,543 | 0.9999 | 1.0000 | 0.9999 | 28,543 | 1.0000 |
| DoS GoldenEye | 2,270 | 1.0000 | 0.9978 | 0.9989 | 2,270 | 0.9978 |
| DoS Slowhttptest | 522 | 0.9886 | 0.9962 | 0.9924 | 516 | 0.9961 |
| DoS Slowloris | 1,158 | 1.0000 | 0.9983 | 0.9991 | 1,002 | 0.9980 |
| FTP-Patator | 1,192 | 0.9992 | 1.0000 | 0.9996 | 1,192 | 1.0000 |
| Heartbleed (too few to measure) | 3 | 1.0000 | 1.0000 | 1.0000 | 3 | 1.0000 |
| Infiltration (too few to measure) | 11 | 1.0000 | 0.8182 | 0.9000 | 11 | 0.8182 |
| Infiltration - Portscan | 21,530 | 0.9250 | 0.8820 | 0.9030 | 1,193 | 0.9975 |
| Portscan | 47,720 | 0.9478 | 0.9677 | 0.9577 | 356 | 0.9916 |
| SSH-Patator | 888 | 0.9977 | 0.9977 | 0.9977 | 888 | 0.9977 |
| Web Attack - Brute Force (too few to measure) | 22 | 1.0000 | 1.0000 | 1.0000 | 22 | 1.0000 |
| Web Attack - SQL Injection (too few to measure) | 4 | 1.0000 | 0.5000 | 0.6667 | 4 | 0.5000 |
| Web Attack - XSS (too few to measure) | 5 | 1.0000 | 0.8000 | 0.8889 | 5 | 0.8000 |

## Per class: time split

| Class | Test flows | Precision | Recall | F1 | Unseen test flows | Unseen recall |
|---|---:|---:|---:|---:|---:|---:|
| BENIGN | 474,771 | 0.9986 | 0.9967 | 0.9976 | 416,945 | 0.9962 |
| Botnet | 221 | 0.9910 | 1.0000 | 0.9955 | 221 | 1.0000 |
| DDoS | 28,544 | 0.9996 | 0.9993 | 0.9994 | 28,544 | 0.9993 |
| DoS GoldenEye | 2,271 | 0.9938 | 0.9925 | 0.9932 | 2,271 | 0.9925 |
| DoS Slowhttptest | 522 | 0.9259 | 0.5747 | 0.7092 | 522 | 0.5747 |
| DoS Slowloris | 1,158 | 0.9529 | 0.6986 | 0.8062 | 993 | 0.6485 |
| FTP-Patator | 1,192 | 0.9992 | 0.9916 | 0.9954 | 1,192 | 0.9916 |
| Heartbleed (too few to measure) | 4 | 1.0000 | 0.7500 | 0.8571 | 4 | 0.7500 |
| Infiltration (too few to measure) | 11 | 1.0000 | 0.8182 | 0.9000 | 11 | 0.8182 |
| Infiltration - Portscan | 21,531 | 0.8605 | 0.8812 | 0.8707 | 1,426 | 0.9979 |
| Portscan | 47,720 | 0.9474 | 0.9658 | 0.9565 | 426 | 0.7418 |
| SSH-Patator | 889 | 0.9988 | 0.9629 | 0.9805 | 889 | 0.9629 |
| Web Attack - Brute Force (too few to measure) | 22 | 1.0000 | 1.0000 | 1.0000 | 22 | 1.0000 |
| Web Attack - SQL Injection (too few to measure) | 4 | 1.0000 | 0.5000 | 0.6667 | 4 | 0.5000 |
| Web Attack - XSS (too few to measure) | 6 | 1.0000 | 0.8333 | 0.9091 | 6 | 0.8333 |

## How to read this

- The random split is comparable to most published work but optimistic: flows of the same attack run, and exact copies, land in both training and test.
- The time split tests each attack on flows that started after all of its training flows that day. It is the better guide, but it is still the same 2017 test network.
- Classes with fewer than 30 test flows are marked: one flow more or less changes their scores a lot.
- These numbers do not say how the model does on your own network; normal traffic there looks different. That is measured when live scoring is added.
