# Datasets

Datasets are not committed to the repo because they are large. Put them here locally.

## CIC-IDS2017 (default)

CIC-IDS2017 is a labeled dataset from the Canadian Institute for Cybersecurity. It covers five days of
traffic on a test network with real attacks mixed in: brute force, DoS and DDoS, port scans, web attacks,
infiltration and a botnet. Every flow is labeled `BENIGN` or with its attack name, so we can count false
positives and false negatives exactly.

1. Go to https://www.unb.ca/cic/datasets/ids-2017.html and download **MachineLearningCSV.zip**.
2. Unzip it so the CSV files sit in `data/cic-ids2017/`:

   ```
   data/cic-ids2017/Monday-WorkingHours.pcap_ISCX.csv
   data/cic-ids2017/Tuesday-WorkingHours.pcap_ISCX.csv
   ...
   ```

3. Score a detector on a sample:

   ```
   lucid-triage evaluate --data data/cic-ids2017 --sample 200000
   ```

The full dataset is about 2.8 million flows. `--sample` keeps runs fast while you iterate.
