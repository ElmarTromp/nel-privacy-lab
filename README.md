# nel-privacy-lab

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24946891.svg)](https://doi.org/10.5281/zenodo.24946891)

Client-side measurement of NEL

The code here is archived on Zenodo ([10.5281/zenodo.24946891](https://doi.org/10.5281/zenodo.24946891)) together with what this repository does not hold: the processed crawl data as CSVs (`analysis/csv/EU`, `analysis/csv/US`) and the runs of `staleness_limit_test/` and `referrer_policy_test/`.

A trial has two sessions on one fresh Chromium profile:

1. **Session 1** navigates to the target once, following its redirects, records every reporting header it saw, and reads which NEL policies Chromium stored: the target's own, those of third parties the page loaded, and that of the host a redirect landed on.
2. **Session 2** relaunches the profile with every collector the trial knows of blackholed and probes each stored policy: three modes induce a failure (DNS, Connection, Application), `success` answers with a local HTTP 200. It then reads the Reporting cache from the NetLog Chromium writes at shutdown.

Session 1's navigation is the only traffic the tool directs at the target, the landing host or any third party. In session 2 the probed host is unresolvable or pinned and firewalled, `http_error` and `success` are answered by a local server, and the target's page a third party is probed from is a local stub served at the target's URL. Every collector is unresolvable, so queued reports are observed locally and never delivered.


## Structure

| Path | Role |
|---|---|
| `main.py` | CLI, target input, the target loop, the console, `batch.json` |
| `trial.py` | one trial: both sessions, the probe modes, the trial's artefacts |
| `browser.py` | every Chromium launch |
| `nel.py` | reading NEL state: headers, the SQLite store, the NetLog |
| `firewall.py` | the self-expiring nftables reject/DNAT used by `tcp_reset`, `http_error`, `success` |
| `netns.py` | one network namespace per worker, which makes parallel trials safe |
| `worker.py` | one trial in a subprocess inside its worker's namespace |
| `fault_server.py` | the local HTTPS server: the 404/200 and the stub documents |
| `crux-202608.csv` | the CrUX list, August 2026, `origin,rank` with bucketed ranks (`--crux`) |
| `nel_trials/` | artefacts, one directory per run. Gitignored|


## Setup

Linux, developed on Fedora. Python 3.14 and `playwright==1.62.0`, which drives the system Chromium (no `playwright install`).

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
dnf install chromium nftables openssl iproute util-linux xorg-x11-server-Xvfb
```

- Chromium is launched from `/usr/bin/chromium-browser`; on Debian pass `--chromium /usr/bin/chromium`.
- Chromium is tested for versions 152 until 154. Each run records the build it launched in `batch.json` (`config.chromium_version`); compare that before comparing runs, and downgrade (`dnf downgrade chromium chromium-common`) if an update breaks something.
- Every run needs root: each trial runs in its own network namespace, and the default probe modes drive nftables. Run `sudo -v` first; the driver never prompts and checks once, before any trial, that it can use nftables and namespaces. On a firewalld host each worker's interface joins the `trusted` zone for the run only (never `--permanent`). 
- The host needs a default route and a non-loopback nameserver; namespaces refuse to start otherwise.


## Running it

Exactly one of `--domain`, `--crux` or `--resume` is required; a bare `python main.py` is a usage error. `--chromium`, `--probe` and `--workers` go **before** the subcommand.

```bash
python main.py run    --domain target.example     # one target, both sessions
python main.py policy --domain target.example     # session 1 only
python main.py run    --crux 500                  # the first 500 CrUX origins
python main.py --workers 3 run --crux 500         # three trials at once, each in its own namespace
python main.py --workers 3 run --resume nel_trials/20261005T132252Z   # continue an interrupted run
```

`--resume` continues an unfinished run in its own directory, with the targets its `batch.json` recorded, and skips every trial it finished. Give it the same subcommand and `--probe` the run started with; `--workers` may differ. It refuses when the Chromium version or a batch constant has changed since, because the run would no longer be one method. A trial that was cut short runs again in a new folder (`<host>-2`), so that target gets a second session-1 navigation; the old folder is kept, and `batch.json`'s `resumes` lists it under `abandoned_trial_dirs`.

A `--crux` run continues past failed targets and can exit 0 with all of them failed: read `batch.json`, not the exit status. Each target is printed when its trial finishes, in completion order; `batch.json` keeps rank order.

CrUX ranks are buckets (1000, 5000, 10000, ...), so within a bucket the order is the file's, not popularity. `http://` origins and origins with an explicit port are skipped.

**Without windows** (sessions are headed, one window per worker), run under Xvfb:

```bash
env -u WAYLAND_DISPLAY XDG_SESSION_TYPE=x11 xvfb-run -a -s "-screen 0 1280x1024x24" \
    python main.py --workers 3 run --crux 500
```

On a Wayland desktop both variable changes are needed, or Chromium picks Wayland and opens windows on the real desktop. On a server without Wayland they are harmless.

Run as a normal user, the driver calls `sudo -n` for every trial, so on a run of hours the sudo ticket can expire, and later trials then fail with `sudo: a password is required` in `batch.json`. Either keep it alive from a second terminal (`while sudo -v; do sleep 240; done`) or run as root, as on the servers below.

**On a server, over SSH.** The servers run everything as root, so there is no `sudo -v` and no ticket to expire. Commands below run from the repo root: `nel-lab/` in root's home on the server.

Once, on the server:

```bash
dnf install -y chromium nftables openssl iproute util-linux xorg-x11-server-Xvfb python3 tmux rsync
```

From the laptop, copy the code. This sends exactly the files git tracks, uncommitted changes included; `.venv`, `nel_trials/`, `analysis/` and anything untracked stay behind. Repeat after every code change, and commit first: a run does not record which code produced it.

```bash
git ls-files -z | rsync -avz --from0 --files-from=- ./ root@SERVER:nel-lab/
```

Once more on the server, after the first copy:

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
chromium-browser --version
```

Run it in tmux, so it survives a dropped SSH session:

```bash
tmux new -s nel
source .venv/bin/activate
xvfb-run -a -s "-screen 0 1280x1024x24" python main.py --workers 1 run --crux 1000 2>&1 | tee run.log
# detach Ctrl-b d, reattach: tmux attach -t nel
```

From the laptop, fetch the results, then delete them on the server: `nel_trials/` is sensitive (see below).

```bash
rsync -avz root@SERVER:nel-lab/nel_trials/ nel_trials/
```

- **Size `--workers` by the server, not the laptop.** A DigitalOcean Regular droplet (4 vCPU, 8 GB) measured about 4.5 times slower per core than the development laptop (Ryzen 7 5800H), so use 1 worker there. The driver's limits are fixed wall-clock times, so a CPU-starved Chromium records more timeouts and stalls: too many workers on a slow box changes the results, not only the speed. Compare a `--crux 20` run there with the same 20 targets on the laptop before a large one.
- **The server's location is part of what is measured.** From an EU region (`ams3`) pages show consent banners as they do on the laptop; from `nyc3` many do not, so fewer prompts are clicked and fewer third-party policies installed. Do not pool or compare runs from different regions.


## Probe modes

`--probe` takes one mode or `all` (the default). Modes are named for the fault induced, not for the report observed.

| Mode | Report expected | How | Root |
|---|---|---|---|
| `dns_unresolved` | `dns.name_not_resolved`, phase `dns` | host mapped to `~NOTFOUND` | no |
| `tcp_reset` | `tcp.refused`, phase `connection` | host pinned to its policy's address, nftables resets it | yes |
| `http_error` | `http.error`, phase `application`, 404 | pinned, DNATed to the local server answering 404 | yes |
| `success` | `ok`, phase `application`, 200 | pinned, DNATed to the local server answering 200 | yes |

The pin uses the address the origin's own stored policy was received on: Chromium rewrites a failure to `dns.address_changed`, or drops a success, when the address differs. The DNAT is kernel-side, so Chromium still sees the pinned address. A mode runs only when the policy's rate for it (`failure_fraction`, or `success_fraction` for `success`) is above 0.

A mode runs in **batches**: one Chromium launch of `min(ceil(1/rate), 10000)` probes, at most 10 batches. It stops at the first batch that queues a report, on an instrument failure, when the policy expires, or after 3 batches in which the fault did not land. The cap keeps a batch to minutes, inside the ~15 minutes Chromium keeps a queued report; below a rate of 0.0001 it means fewer than one expected report per batch, so a null there is weak evidence. A batch lost because the browser would not close is run once more; session 1 is never repeated, since that would be a second real request.

Each probe goes to `https://<origin>/<mode>?nel_trial=<mode>-<batch>-<probe>#nel`; a report is evidence only when its `url` matches one of the batch's probe URLs exactly (fragment aside). Filter out `depth > 0` reports: they are about uploads, not probes.


## Which policies are probed

Each at its own exact origin:

- **the target's own**, by top-level navigation;
- **third parties**: policies Chromium stored, under the target's page, for origins of another registrable domain that the page loaded. Nothing is guessed or enumerated. A policy stored under a same-site key is probed with a `fetch` from the target's page, one stored under a cross-site key with a `fetch` from a nested cross-site frame;
- **the redirect's landing host**, the final hop. A same-site landing is probed only when the target has no probeable policy of its own; a cross-site one always is;
- **intermediate redirect hops** that stored a policy of their own from their redirect response, only when cross-site to the target.

A third-party policy is probed from a page on the site it was stored under: session 1's landing URL if that is on it, else the target URL, else not at all (`not_probed_no_document_on_nak_site`).

A policy is probed only when its collectors can be named, from the store or from the `Report-To` headers it served; otherwise it is `not_probed_no_known_collector`. Every batch blackholes every collector the trial learned of (`trial_collectors` in `nel-policies.json`), not only the probed policy's, because a batch also produces reports about other hosts, such as the stub page at the landing host.


## Reading the results

```
[1/1] target.example ... no_policy_header_third_party_found
        target.example  not probed
        www.target.example (redirect)  dns_unresolved=network_error_queued  ...
        cdn.thirdparty.example  dns_unresolved=network_error_queued  ...  success=ok_report_queued
        frames.embedded.example (cross_site)  dns_unresolved=network_error_queued  ...
```

### `batch.json`

One per run, rewritten at most once a minute while the run goes, on an interrupt, and when it finishes; every write is atomic. Each trial is also appended to `trials.jsonl` the moment it ends, which is what `--resume` reads. It holds `config` (batch constants, Chromium version), `target_source` and `targets` (the exact hosts that ran, in rank order), `trials` (one entry per target) and, once a run finishes, `counts` (histograms of every outcome, error category, net error and HTTP status). A resumed run also has `resumes`, one record per `--resume`.

Every entry has the same keys, `null` where they do not apply:

| Key | Meaning |
|---|---|
| `target_url`, `trial_dir` | the target and its folder |
| `outcome` | about the **target's own** policy (below) |
| `error_category` | `none`, `dns`, `navigation`, `http_status`, `trial_exception`, `mode_error`, `worker_crash`, `consent_guard`, `close_wedge`, `screenshot` |
| `gai_error`, `net_error` | resolver error (`EAI_NONAME`), Chromium error (`ERR_NAME_NOT_RESOLVED`) |
| `http_status`, `document_status` | the main document's status; the first only when not 200 |
| `error`, `incomplete` | an exception that cut the trial short; `incomplete: true` means "not a null" |
| `redirect_chain` | each hop as `{host, status}` |
| `close_wedges`, `close_wedge_kinds` | launches whose browser would not close and was signalled, as `session:stage:signal`; detail in `error.json` |
| `landing` | `{host, same_site, outcome, modes}` |
| `hops` | one row per cross-site intermediate redirect hop with its own policy: `{host, same_site, outcome, modes}` |
| `modes` | the target's own policy, one record per mode |
| `discovered` | one row per third-party policy: `{host, nak_is_cross_site, outcome, modes}` |

A mode record is `{outcome, rate, batch_size, batches, probes_sent, probes_behaved, reports_queued, evidence_reports, close_wedges, retries, evidence_batch}`.

### Outcomes

| Target outcome | Meaning |
|---|---|
| `network_error_queued`, ... | the target's own modes' result, promoted |
| `policy_recorded` | usable policy found (`policy` runs) |
| `no_policy_header` | no NEL policy |
| `no_policy_header_third_party_found` | none of its own, but a third party installed one |
| `policy_header_unparseable[_third_party_found]` | NEL header is not valid JSON |
| `policy_without_collector[_third_party_found]` | collectors cannot be named, not probed |
| `store_unreliable` | Chromium did not shut down cleanly; store unreadable |
| `target_unresolvable` | no address; no browser launched |
| `target_unreachable` | resolves, but the navigation failed |
| `failed` | raised before measuring anything |

| Mode outcome | Meaning |
|---|---|
| `network_error_queued`, `ok_report_queued` | evidence |
| `inconclusive_no_queued_report` | budget spent, nothing queued: a null |
| `probe_did_not_fail`, `probe_did_not_complete` | the fault did not land |
| `policy_expired` | the policy expired during the mode; not a null |
| `not_run_rate_zero`, `not_run_no_received_ip_address`, `not_run_policy_expired` | skipped |
| `netlog_unreadable`, `no_reporting_info_in_netlog`, `blocked_before_network`, `probe_stalled`, `rule_lapsed`, `address_mismatch` | instrument failure; not a null |
| `failed` | the mode raised |

A third party, landing host or hop never probed is `not_probed_<reason>` (`no_known_collector`, `no_stored_policy`, `same_site_as_target`, `already_probed_as_third_party`, `no_document_on_nak_site`); one whose modes were all skipped for one reason carries that reason, else `no_attempts_run`.


## Trial folders

```
nel_trials/<run>/
├── batch.json
├── trials.jsonl                      <- one line per finished trial, as it ends
└── target.example/                   <- the target's whole site
    ├── nel.json, report-to.json, reporting-endpoints.json
    ├── nel-policies.json             <- session 1: policy, store, landing, redirect chain
    ├── error.json                    <- only when something went wrong
    ├── netlog-policy.json.zst, policy-screenshot.png, policy-store/
    ├── netlog-[redirect-]<mode>-<batch>.json.zst
    ├── queued-reports-[redirect-]<mode>-<batch>.json
    ├── cdn.thirdparty.example/       <- a third party (relation: embedded)
    └── other.example/                <- a cross-site landing site (relation: redirect)
```

- Every folder has the same header files, a list of `{value, variants, hosts}`. Hosts of one site are merged, and values differing only in a URL query string are one entry; `value` is a raw value as served. A missing file means the header was not served.
- `queued-reports-*.json` is Chromium's whole Reporting cache, verbatim, so it also holds non-evidence reports. `null` means the NetLog was unreadable, not "no reports".
- NetLogs are zstd-compressed when the trial ends (~26x). From Python, `nel.open_netlog(path)` streams one as text lines and `nel.load_netlog(path)` returns its `polledData`; on the command line, `zstd -dc netlog-policy.json.zst | less`.
- A `cross_site-` filename segment marks a frame-probed batch, `redirect-` a landing host's, `hop-` an intermediate hop's, and `site_<site>-` a host stored under two sites with the same NAK bit. Only each mode's newest batch is kept, so its number is the batch count.

**`nel_trials/` is sensitive**: third-party URLs and collector tokens in cleartext, real cookies and history in `profile/` while a trial runs (deleted when it ends), and screenshots that may show personal content. Check a trial's files before sharing them.


## Constants

Not command-line options; runs are comparable only with the same values. `batch.json`'s `config` records the ones that shape a batch.

| Constant | Value | Meaning |
|---|---|---|
| `trial.MAX_FAULT_BATCHES` | `10` | batches per mode |
| `trial.MAX_BATCH_PROBES` | `10000` | probes per batch at most |
| `trial.MAX_UNBEHAVED_BATCHES` | `3` | batches without the fault landing before a mode gives up |
| `trial.SETTLE_MS` | `1000` | pause after a batch's last probe, before shutdown |
| `trial.PROBE_TIMEOUT_MS` | `5000` | ceiling on one `fetch` probe |
| `browser.NAVIGATION_TIMEOUT_MS` | `20000` | ceiling on session 1's navigation |
| `browser.CLOSE_TIMEOUT_S` | `60` | teardown ceiling before the browser is signalled |
| `firewall.BLOCK_TIMEOUT_S` | `900` | nftables entry lifetime, so a crashed run leaves nothing |
| `main.TARGET_DELAY_MS` | `1000` | pause between targets |


## AI disclosure

Generative AI (Anthropic's Claude Opus 5 and Opus 5.5, via Claude Code) was used to help write and debug code. The research question and methodology are our own. We reviewed all AI-generated code and validated the method through field runs.