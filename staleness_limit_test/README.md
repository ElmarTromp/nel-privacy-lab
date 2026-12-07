# staleness_limit_test

Does Chromium still queue a NEL report under a policy it received **48+ hours ago**? The W3C NEL draft describes a
policy going stale; this measures whether Chromium applies such a limit, or only `max_age`.

It reuses the lab's own launch, probe and parsing code (`browser.py`, `trial.py`, `nel.py`) on one domain, default
`cloudflare.com`: `failure_fraction` 1.0, so a single probe should always queue a report, and `max_age` 7 days, so the
policy is still unexpired at 48 h.

## Method

1. **`install`** navigates to the domain once (the only real request), stores the policy in a fresh profile, clears that
   profile's HTTP cache and service workers, and copies it into two arms:
   - `profile-control` is probed **straight away**, which proves the probe queues a report while the policy is fresh
   - `profile-aged` is **left untouched** until it is probed later
2. **`probe`**, from 48 h after install, probes both arms again.

Two arms, because staleness could be measured from when a policy was *received* or from when it was last *used*: the
aged arm has never been used, while the control arm was used at install. If the aged arm stops reporting and the
control arm does too, age since receipt is what matters; if only the aged arm stops, last use is.

Each probe is `dns_unresolved`: the probed host and every collector the profile knows are mapped to `~NOTFOUND`, so
nothing leaves the machine and the probe cannot re-fetch (and so refresh) the policy. It needs no root. Every probe
records the stored policy *before* probing (`last_access`, `expires`), the Chromium version, the NetLog, the queued
reports, and a verdict:

| verdict | meaning |
|---|---|
| `report_queued` | the policy still produced a report |
| `no_report_queued` | the probe failed as intended and no report was queued: the finding |
| `policy_gone_from_store` | Chromium dropped the policy itself |
| `instrument_failure_*` | the NetLog was unreadable or the probe did not fail; not a result |

Chromium is not version-locked here, so a run records the version at install and at every
probe and flags `same_chromium_as_install: false` if it changed in between.

## Run it

```bash
source .venv/bin/activate
python staleness_limit_test/staleness.py install                 # now: installs, probes the control arm
python staleness_limit_test/staleness.py status                  # any time
python staleness_limit_test/staleness.py probe                   # from 48 h later; refuses earlier without --force
python staleness_limit_test/staleness.py probe --final           # last probe: also deletes the profiles
```

`probe` can be repeated (e.g. at 48 h, 72 h, 7 days) until `--final`. Results accumulate in
`runs/<install time>/results.json`; each probe's artefacts are in `runs/<id>/probe-<arm>-<time>/`.

## Our result
```bash
$ python staleness_limit_test/staleness.py probe 
run 20261004T153338Z: probing 50.3 h after install
  control     50.3 h after install: report_queued (3 evidence report(s), 3/3 probes failed as intended)
  aged        50.3 h after install: report_queued (3 evidence report(s), 3/3 probes failed as intended)
Elapsed: 4.7s
```