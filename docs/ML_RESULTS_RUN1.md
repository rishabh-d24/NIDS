# Machine-learning results, run 1 (CIC-IDS2017, corrected): training diverged

> **Run 1 is kept as a record; do not use its models.** Training went wrong: the model's loss on its own **training** data went up instead of down after the second boosting round, so early stopping ended training after 11 of the allowed 300 rounds, and the saved models are that broken state. Loss per round (log-loss, from the saved models' `train_score_` and `validation_score_`; the validation part is the 10 % held out of the training data, not the test set):
>
> | Split | Round 0 → 11, training loss | Round 0 → 11, validation loss |
> |---|---|---|
> | random | 0.7062, 0.6414, 0.778, 4.2428, 11.1086, 12.1312, 9.6302, 8.8492, 9.0995, 8.9146, 9.7404, 9.9771 | 0.7061, 0.5916, 0.6687, 5.6792, 12.3287, 13.8578, 11.5353, 9.9765, 10.6695, 9.9322, 9.9947, 10.3258 |
> | time | 0.7061, 0.5951, 1.3785, 4.0454, 10.7945, 7.51, 17.2025, 14.2181, 12.7947, 22.1019, 27.9821, 26.7444 | 0.7061, 0.6626, 1.3809, 4.3661, 11.9466, 7.9099, 18.8647, 14.9554, 13.2777, 22.2486, 29.4605, 28.3472 |
>
> Likely cause (not proven): with `l2_regularization` 0, a leaf where the model is already almost certain gets a huge update. The fix is Change 1 in [TRAINING_PLAN.md](TRAINING_PLAN.md); the results of the run with the fix are in [ML_RESULTS.md](ML_RESULTS.md). The text below is unchanged from what the training script wrote.

Written by `python -m nids train` on 2026-12-26 (run `20261226-095918`). The rules (rows removed, features, splits, model) were fixed beforehand in [TRAINING_PLAN.md](TRAINING_PLAN.md). Every number below comes from this run; the full numbers, including confusion matrices, are in the run's JSON file (`models/`, not uploaded).

Data: 2,099,976 flows read; removed 11,979 "Attempted", 158,468 DoS Hulk and 5 with non-finite values; 1,929,524 kept in 15 classes. Model: HistGradientBoostingClassifier, seed 20261226. Versions: python 3.13.2, numpy 2.5.5, pandas 3.1.2, scikit-learn 1.10.0, joblib 1.6.0.

## Summary

| | Random split | Time split |
|---|---:|---:|
| Training flows | 1,350,666 | 1,350,658 |
| Test flows | 578,858 | 578,866 |
| Boosting rounds used | 11 | 11 |
| Training time | 22 s | 21 s |
| Macro F1 | 0.6929 (15 classes) | 0.6009 (15 classes) |
| Accuracy | 98.82 % | 98.24 % |
| Attack vs benign: precision | 0.9776 | 0.9528 |
| Attack vs benign: recall | 0.9976 | 0.9935 |
| Attack vs benign: F1 | 0.9875 | 0.9728 |
| False-alarm rate (benign flows flagged) | 0.50 % (2,376 of 474,769) | 1.08 % (5,118 of 474,771) |
| Test flows whose exact features occur in training | 126,823 (21.91 %) | 125,390 (21.66 %) |
| Unseen test flows only: macro F1 | 0.6930 | 0.5675 |
| Unseen test flows only: false-alarm rate | 0.57 % | 1.22 % |

Macro F1 averages over the classes present in each test set.

## Per class: random split

| Class | Test flows | Precision | Recall | F1 | Unseen test flows | Unseen recall |
|---|---:|---:|---:|---:|---:|---:|
| BENIGN | 474,769 | 0.9995 | 0.9950 | 0.9972 | 415,809 | 0.9943 |
| Botnet | 221 | 0.8462 | 0.9457 | 0.8932 | 221 | 0.9457 |
| DDoS | 28,543 | 0.9996 | 0.9998 | 0.9997 | 28,543 | 0.9998 |
| DoS GoldenEye | 2,270 | 0.9488 | 0.9797 | 0.9640 | 2,270 | 0.9797 |
| DoS Slowhttptest | 522 | 0.8000 | 0.8429 | 0.8209 | 516 | 0.8411 |
| DoS Slowloris | 1,158 | 0.9216 | 0.9853 | 0.9524 | 1,002 | 0.9830 |
| FTP-Patator | 1,192 | 0.9975 | 0.9975 | 0.9975 | 1,192 | 0.9975 |
| Heartbleed (too few to measure) | 3 | 0.0000 | 0.0000 | 0.0000 | 3 | 0.0000 |
| Infiltration (too few to measure) | 11 | 0.0000 | 0.0000 | 0.0000 | 11 | 0.0000 |
| Infiltration - Portscan | 21,530 | 0.9246 | 0.8771 | 0.9003 | 1,193 | 0.9162 |
| Portscan | 47,720 | 0.9475 | 0.9668 | 0.9571 | 356 | 0.8736 |
| SSH-Patator | 888 | 0.9787 | 0.9820 | 0.9803 | 888 | 0.9820 |
| Web Attack - Brute Force (too few to measure) | 22 | 0.9524 | 0.9091 | 0.9302 | 22 | 0.9091 |
| Web Attack - SQL Injection (too few to measure) | 4 | 0.0000 | 0.0000 | 0.0000 | 4 | 0.0000 |
| Web Attack - XSS (too few to measure) | 5 | 0.0000 | 0.0000 | 0.0000 | 5 | 0.0000 |

## Per class: time split

| Class | Test flows | Precision | Recall | F1 | Unseen test flows | Unseen recall |
|---|---:|---:|---:|---:|---:|---:|
| BENIGN | 474,771 | 0.9986 | 0.9892 | 0.9939 | 416,945 | 0.9878 |
| Botnet | 221 | 0.9138 | 0.9593 | 0.9360 | 221 | 0.9593 |
| DDoS | 28,544 | 0.9992 | 0.9992 | 0.9992 | 28,544 | 0.9992 |
| DoS GoldenEye | 2,271 | 0.9522 | 0.9921 | 0.9717 | 2,271 | 0.9921 |
| DoS Slowhttptest | 522 | 0.5988 | 0.5690 | 0.5835 | 522 | 0.5690 |
| DoS Slowloris | 1,158 | 0.8479 | 0.6934 | 0.7629 | 993 | 0.6425 |
| FTP-Patator | 1,192 | 0.9966 | 0.9916 | 0.9941 | 1,192 | 0.9916 |
| Heartbleed (too few to measure) | 4 | 0.0000 | 0.0000 | 0.0000 | 4 | 0.0000 |
| Infiltration (too few to measure) | 11 | 0.0000 | 0.0000 | 0.0000 | 11 | 0.0000 |
| Infiltration - Portscan | 21,531 | 0.8595 | 0.8758 | 0.8676 | 1,426 | 0.9229 |
| Portscan | 47,720 | 0.9466 | 0.9651 | 0.9558 | 426 | 0.6643 |
| SSH-Patator | 889 | 0.9394 | 0.9595 | 0.9494 | 889 | 0.9595 |
| Web Attack - Brute Force (too few to measure) | 22 | 0.0000 | 0.0000 | 0.0000 | 22 | 0.0000 |
| Web Attack - SQL Injection (too few to measure) | 4 | 0.0000 | 0.0000 | 0.0000 | 4 | 0.0000 |
| Web Attack - XSS (too few to measure) | 6 | 0.0000 | 0.0000 | 0.0000 | 6 | 0.0000 |

## How to read this

- The random split is comparable to most published work but optimistic: flows of the same attack run, and exact copies, land in both training and test.
- The time split tests each attack on flows that started after all of its training flows that day. It is the better guide, but it is still the same 2017 test network.
- Classes with fewer than 30 test flows are marked: one flow more or less changes their scores a lot.
- These numbers do not say how the model does on your own network; normal traffic there looks different. That is measured when live scoring is added.
