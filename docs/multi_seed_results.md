Controlled synthetic hard benchmark (time split), 20 seeds, mean +/- standard deviation (with seed-0 95% window bootstrap CI)

| Detector | Dataset | Precision | Recall | F1 [Seed-0 95% CI] | PR-AUC [Seed-0 95% CI] | ROC-AUC | Benign FPR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OR Ensemble (IF+Z) | synthetic hard (time) | 0.793 +/- 0.072 | 0.942 +/- 0.056 | 0.859 +/- 0.052 [0.753, 0.921] | 0.948 +/- 0.046 [0.913, 1.000] | 0.978 +/- 0.018 | 0.010 +/- 0.004 |
| Z-score | synthetic hard (time) | 0.888 +/- 0.077 | 0.910 +/- 0.082 | 0.895 +/- 0.064 [0.824, 0.965] | 0.929 +/- 0.064 [0.917, 1.000] | 0.977 +/- 0.024 | 0.005 +/- 0.004 |
| Isolation Forest | synthetic hard (time) | 0.604 +/- 0.119 | 0.360 +/- 0.095 | 0.438 +/- 0.076 [0.308, 0.612] | 0.463 +/- 0.075 [0.355, 0.659] | 0.850 +/- 0.036 | 0.010 +/- 0.006 |
| LocalOutlierFactor | synthetic hard (time) | 0.721 +/- 0.106 | 0.732 +/- 0.188 | 0.718 +/- 0.143 [0.575, 0.792] | 0.832 +/- 0.126 [0.793, 0.964] | 0.967 +/- 0.022 | 0.011 +/- 0.004 |
| OneClassSVM | synthetic hard (time) | 0.771 +/- 0.091 | 0.885 +/- 0.100 | 0.816 +/- 0.062 [0.660, 0.857] | 0.899 +/- 0.074 [0.904, 0.997] | 0.975 +/- 0.020 | 0.011 +/- 0.006 |
