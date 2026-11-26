# Data Card - TriageMate Alert Dataset

## Summary


The dataset contains 188 alert records and 188 corresponding ground-truth
labels. It combines generated examples with selected records from public
security research datasets. It is intended for coursework, testing, and
demonstration; it is not representative of production SOC traffic.

## Dataset files

- `all_alerts.jsonl` - 188 alert records, one JSON object per line. Ground-truth
  category and priority labels are kept separately.
- `all_labels.csv` - 188 rows keyed by `alert_id`, with `label_category` and
  `label_priority`.

Every alert ID is unique, every label ID is unique, and the IDs in these two
files match.

## Sources and provenance

| Source | Records | Description |
| --- | ---: | --- |
| Synthetic | 91 | Generated with `data/generate_alerts.py`, seed 42. The generator uses documentation and private IP ranges. |
| OTRF Security-Datasets | 93 | Selected records from public OTRF dataset recordings. The exact dataset path and any background-event note are stored in each alert's `data_source` field. |
| Splunk Attack Data | 4 | Selected records from public Splunk Attack Data logs. The exact source path is stored in each alert's `data_source` field. |
| **Total** | **188** | |

The synthetic examples can be generated with
`python data/generate_alerts.py --count 91 --seed 42`. This recreates a
synthetic sample; it does not rebuild the combined dataset, which also includes
curated OTRF and Splunk records.

Sources:

1. OTRF Security-Datasets - https://github.com/OTRF/Security-Datasets
2. Splunk Attack Data - https://github.com/splunk/attack_data

## Schema

Alerts use the application's SIEM-style schema, including `alert_id`,
`timestamp`, `rule_name`, `vendor_severity`, `log_source`, `host`, `user`,
`source`, `destination`, `raw_log`, and `data_source`. `host`, `user`,
`source`, and `destination` may be nested objects. The `data_source` field
retains the source dataset path or, for generated rows, the generator and seed.

## Ground-truth label distribution

### Category

| Category | Count |
| --- | ---: |
| benign | 45 |
| credential_attack | 45 |
| false_positive | 40 |
| lateral_movement | 40 |
| ransomware | 18 |
| **Total** | **188** |

### Priority

| Priority | Count |
| --- | ---: |
| Critical | 43 |
| High | 60 |
| Low | 85 |
| **Total** | **188** |

There are no `Medium` priority labels in the current ground truth.

## Labelling

Attack labels are based on the described activity and source context. Some
benign and false-positive records are background events or team-labelled
examples; those labels are not necessarily provided by the original source
dataset. The `data_source` field includes relevant provenance notes where
available. Treat the CSV labels as the project's evaluation ground truth, not
as independently verified production incident outcomes.

## Limitations

- This is a small, curated mixture of generated and public research records,
  not a random sample of enterprise alerts.
- Source records can be related or share similar activity. A random
  alert-level train/test split can therefore overstate generalization to
  genuinely new sources or attack scenarios.
- Ransomware has fewer examples (18) than the other categories.
- The synthetic generator alone cannot reproduce the complete mixed-source
  dataset.
- Public research records and generated examples do not establish that the
  system will perform similarly on a real organization's telemetry. Do not
  upload private production logs to hosted model providers without
  authorization.
