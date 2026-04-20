# CapScope Evaluation Materials

This directory contains the materials supporting the evaluation described in the
accompanying paper.

## Contents

| File | Purpose |
|---|---|
| `evaluation_results.csv` | Per-sample detection outcomes from the live malware corpus (553 samples). |
| `atomic_red_team.md` | Atomic Red Team commands used for the ART evaluation (30 tests, 20 MITRE ATT&CK techniques). |
| `benign_installers.md` | Software installations and administrative scripts used for the false-positive evaluation (33 installers, 19 scripts). |

## `evaluation_results.csv`

One row per sample in the live malware corpus. The detection engine was run in
`--detect` mode against each sample on the Windows 11 target VM, with network
services provided by INetSim. The CSV records the aggregated outcome CapScope
produced for each sample.

### Columns

| Column | Description |
|---|---|
| `md5` | MD5 hash of the submitted sample. |
| `verdict` | Highest verdict tier reached anywhere in the sample's process tree. One of `Suspicious`, `OutOfBound`, or `ConfirmedAttackChain`. |
| `rule_count` | Total number of distinct rule fires across all monitored processes in the sample's tree. |
| `oob_count` | Number of monitored processes that reached OutOfBound or above. |
| `lolbin_count` | Number of distinct monitored LOLBin images observed in the sample's tree. |
| `lolbins_seen` | Comma-separated list of the LOLBin images observed. |
| `rules_fired` | Semicolon-separated list of every rule that fired, in the form `RULE-ID` for chain-level rules or `RULE-ID:Verdict` for per-process rules. Rule IDs use the detection scheme documented in `../docs/DETECTIONS.md`. |
| `signals` | Comma-separated list of distinct behavioral signal short names observed. |

### Aggregate statistics

- Samples: 553
- Threat categories: 12
- `ConfirmedAttackChain` verdicts: 313 (56.6 percent)
- `OutOfBound` verdicts: 240 (43.4 percent)
- `Missed` (no verdict): 0

The paper's Section 4 provides the full verdict breakdown by threat category and
discusses the role of chain-level escalation in reaching the `OutOfBound` and
`ConfirmedAttackChain` verdicts.

## Reproducing the evaluation

1. Build CapScope from `../src/` following the instructions in the top-level
   `../README.md`.
2. Prepare the isolated Windows 11 VM and Kali + INetSim network sink VM as
   described in the top-level `README.md` section `Testing Environment`.
3. Obtain the sample set. Sample hashes are listed in the `md5` column of
   `evaluation_results.csv`. Samples were sourced from MalwareBazaar following
   targeted search on VirusTotal for LOLBin-bearing behavior. We do not
   redistribute the binaries.
4. Launch `CapScope.exe --detect` on the target VM.
5. Detonate each sample individually. JSONL output is written to
   `C:\CapScope\logs\`.
6. Aggregate the per-sample JSONL records into a row per sample using the
   highest verdict reached in the tree, following the column schema above.

For the ART evaluation, see `atomic_red_team.md`. For the benign workload, see
`benign_installers.md`.
