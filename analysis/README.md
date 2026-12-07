# analysis

Notebooks that flatten one run of `nel_trials/` into relational CSVs (`csv/<RUN>/`) and analyse them.

One notebook per part of the report's Analysis section.

| notebook | what |
|---|---|
| `00_export` | every run in `RUNS` (EU and US) → CSVs, field-coverage audit, integrity checks. Run this first |
| `01_collection` | units: targets reached, unresolvable, unreachable and failed; the internal-validity checks |
| `02_prevalence` | RQ1: prevalence, served vs stored, fields vs the W3C defaults, most common configurations, sampling rates, lifetime |
| `03_actors` | RQ2: installers by role, collectors, owners and purposes from DuckDuckGo Tracker Radar (`entity_map.json`, `categorized_trackers.csv`, CC BY-NC-SA 4.0) |
| `04_reports` | RQ3, over policies that queued a report: body fields and URL sanitisation vs the W3C draft, referrer, nominated headers, the staleness test (`staleness_limit_test/`) and the referrer policy test (`referrer_policy_test/`) |
| `05_vantage` | RQ4: the main views of 01–03 for EU and US side by side, volume, the third parties seen from one side only and their owners, and the share of those where only that side clicked a cookie prompt |
| `06_reporting_endpoints` | RQ5: `Reporting-Endpoints` prevalence and endpoint names per vantage |

## CSVs

`00_export` writes one folder per run, `csv/<RUN>/` (`EU`, `US`), the same tables in each. Every table but `run.csv` has `trial_id`, one target's trial; the policy tables add `policy_id`.

| file | one row per |
|---|---|
| `run.csv` | the run: its configuration, Chromium version, start and end |
| `targets.csv` | target: outcome, error category, landing URL, consent click |
| `redirect_hops.csv` | HTTP hop of the target's navigation |
| `policies.csv` | policy we probed or could probe; `role` is `target`, `landing`, `hop` or `third_party` |
| `mode_results.csv` | policy × probe mode: outcome, rate, batches, probes, reports |
| `store_policies.csv` | NEL policy in Chromium's store, with `party` (`first` or `third`) |
| `collectors.csv` | endpoint in Chromium's store |
| `store_endpoint_groups.csv` | endpoint group in Chromium's store |
| `headers.csv` | raw `NEL`, `Report-To` or `Reporting-Endpoints` value × the host that served it |
| `report_to_groups.csv` | group × endpoint of a `Report-To` value |
| `reporting_endpoints_header.csv` | endpoint of a `Reporting-Endpoints` value |
| `third_party_folders.csv` | host subfolder of a trial, and why it exists |
| `reports.csv` | report Chromium queued, with `is_evidence` |
| `errors.csv`, `close_wedges.csv`, `foreign_traffic.csv` | a trial's `error.json` and its lists |

`00_export`'s first cell lists the join keys.

Notebooks count one evidence report per policy × fault, the first; `reports.csv` keeps them all for 00's integrity checks.

`common.py` holds what they share. Notebooks 01–04 set `RUN`, a folder name under `nel_trials/` (`EU`); `None` takes the alphabetically last. 05 and 06 set `RUNS` instead, a vantage label per run.

The notebooks are run in place and keep their outputs.

```bash
pip install -r analysis/requirements.txt          # into the repo's .venv
cd analysis
jupyter lab
```
