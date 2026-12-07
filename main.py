"""Two-session NEL queue-capture trial driver.
Session 1 installs a NEL policy; session 2 probes with collectors blackholed.
The evidence is the Reporting cache in session 2's NetLog.
"""

import argparse
import csv
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import browser
import netns
import trial

# The ranked lists: name -> (file, target column, rank column)
RANKED_LISTS = {
    # CrUX: origin,rank, ranks bucketed (1000, 5000, ...)
    "crux": (Path("crux-202608.csv"), 0, 1),
}

# Pause between targets; staggers the first wave when parallel
TARGET_DELAY_MS = 1_000

# Max error length kept in a batch.json entry
ERROR_CHARS = trial.ERROR_CHARS

# Seconds between mid-run rewrites of batch.json; the journal has every trial at once
BATCH_WRITE_INTERVAL_S = 60

# One line per finished trial, appended as it ends: the record --resume reads
JOURNAL_FILE = "trials.jsonl"

# batch.json config keys a resumed run must share with the run it continues
RESUME_CONFIG_KEYS = ("chromium_version", "settle_ms", "max_batch_probes", "max_fault_batches",
                      "consent_click")

# A worker ended by one of these was stopped (Ctrl-C, kill, a dropped SSH session), not broken
INTERRUPT_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
# As a subprocess return code: -N when the signal killed it, 128+N when a shell reported it
INTERRUPTED_RETURNCODES = {-s for s in INTERRUPT_SIGNALS} | {128 + s for s in INTERRUPT_SIGNALS}


# A trial stopped from outside: left out of the record, so --resume runs it again
class TrialInterrupted(Exception):
    pass


# Set the moment an interrupt arrives; whatever a trial reports after it, it was cut short
STOPPING = threading.Event()


# Ctrl-C, SIGTERM and SIGHUP all stop the recording first, then unwind like Ctrl-C so cleanup runs
def interrupt(signum, frame) -> None:
    STOPPING.set()
    raise KeyboardInterrupt(signal.Signals(signum).name)


# A bare domain becomes https at the root; a full URL is used as-is
def normalise_target(entry: str) -> str:
    line = entry.strip()
    parts = urlsplit(line if "://" in line else f"https://{line}")
    if parts.scheme != "https" or not parts.hostname or " " in line:
        raise SystemExit(f"Not a usable HTTPS target: {line!r}. "
                         "Give a domain or a complete https:// URL")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


# The first usable targets of a ranked list
def read_ranked_list(name: str, count: int) -> tuple[list[str], dict]:
    path, target_column, rank_column = RANKED_LISTS[name]
    if not path.is_file():
        raise SystemExit(f"No ranked list at {path.resolve()}. "
                         "Put the file there, or use --domain for one target.")
    targets: list[str] = []
    seen: set[str] = set()
    skipped = 0
    last_rank = None
    # newline="" lets csv handle CRLF line endings
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        for index, row in enumerate(csv.reader(handle)):
            # A header row is not a target, and not a skipped one either
            if index == 0 and len(row) > rank_column and not row[rank_column].strip().isdigit():
                continue
            if len(row) <= max(target_column, rank_column):
                skipped += 1
                continue
            entry = row[target_column].strip()
            try:
                target = normalise_target(entry) if entry else None
            except SystemExit:
                # One bad row must not end the run; http:// lands here too
                target = None
            # A non-default port breaks the resolver, DNAT and fault-server mapping
            if target is not None and urlsplit(target).port is not None:
                target = None
            if target is None:
                skipped += 1
                continue
            # A duplicate host is still one trial
            if target not in seen:
                seen.add(target)
                targets.append(target)
                last_rank = row[rank_column].strip()
            if len(targets) >= count:
                break
    if not targets:
        raise SystemExit(f"No usable targets in column {target_column + 1} of {path}")
    return targets, {"list": name, "file": str(path), "requested": count,
                     "resolved": len(targets), "rows_skipped": skipped,
                     "last_rank": last_rank}


# The batch shape every trial of this run ran under
def batch_header(args, targets: list[str]) -> dict:
    # Read from the actual binary, so the record says what ran
    version, version_line = browser.chromium_version(args.chromium)
    return {"started_utc": trial.utc_now(), "command": args.command,
            "probe_sequence": args.probe,
            "config": {"chromium": args.chromium,
                       "chromium_version": version,
                       "chromium_version_line": version_line,
                       "settle_ms": trial.SETTLE_MS,
                       "max_batch_probes": trial.MAX_BATCH_PROBES,
                       "max_fault_batches": trial.MAX_FAULT_BATCHES,
                       # Session 1 clicks a cookie prompt's accept button
                       "consent_click": True,
                       "consent_search_ms": browser.CONSENT_SEARCH_MS,
                       "consent_wait_ms": browser.CONSENT_WAIT_MS,
                       "consent_close_timeout_s": browser.CONSENT_CLOSE_TIMEOUT_S,
                       "consent_guard_s": browser.CONSENT_GUARD_S,
                       "consent_escalate_s": browser.CONSENT_ESCALATE_S,
                       "workers": args.workers},
            # Where the targets came from; None for --domain
            "target_source": getattr(args, "target_source", None),
            "targets": list(targets), "trials": []}


# Errnos meaning the name really has no address
NO_ADDRESS_ERRNOS = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}


# getaddrinfo errnos by symbolic name, e.g. EAI_NONAME rather than -2
GAI_ERROR_NAMES = {getattr(socket, name): name for name in dir(socket)
                   if name.startswith("EAI_")}


# The resolver error when the name really has no address, else None
def no_address_error(host: str) -> socket.gaierror | None:
    try:
        socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        # Anything but a definite "no such name" means the trial runs
        return error if error.errno in NO_ADDRESS_ERRNOS else None
    except OSError:
        return None
    return None


# An exception as one line for batch.json
def error_text(error: BaseException, prefix: str = "") -> str:
    return f"{prefix}{type(error).__name__}: {error}"[:ERROR_CHARS]


# Every key an entry carries, so a run loads as one table; null if n/a
def empty_entry(url: str) -> dict:
    return {"target_url": url, "trial_dir": None, "outcome": None,
            "error_category": "none", "gai_error": None, "net_error": None,
            "http_status": None, "document_status": None, "navigation_error": None,
            "error": None, "incomplete": False, "error_file": None,
            "failure_fraction": None, "success_fraction": None,
            "redirect_chain": None, "landing": None, "hops": [], "close_wedges": 0, "close_wedge_kinds": [],
            "consent": None,
            "modes": {}, "discovered": []}


# The batch.json entry of a trial that measured nothing
def bare_entry(url: str, outcome: str, error: str | None = None) -> dict:
    entry = empty_entry(url)
    entry["outcome"] = outcome
    if error:
        entry["error"] = error[:ERROR_CHARS]
        entry["incomplete"] = True
    return entry


# One record per policy session 1 found, joined on (host, NAK bit, NAK site)
def discovered_entries(state: dict) -> list[dict]:
    results = {(r["host"], r.get("nak_is_cross_site"), r.get("nak_site_host")): r
               for r in state.get("discovered_results") or []}
    rows = []
    for found in state.get("discovered") or []:
        cross_site = found.get("nak_is_cross_site")
        result = results.get((found["origin_host"], cross_site, found.get("nak_site_host"))) or {}
        rows.append({"host": found["origin_host"],
                     "nak_is_cross_site": cross_site,
                     "nak_site_host": found.get("nak_site_host"),
                     "outcome": result.get("outcome"),
                     "modes": result.get("modes") or {}})
    return rows


# One whole trial, as one batch.json entry
def run_one(url: str, run_dir: Path, args, dir_note: Path) -> dict:
    entry = empty_entry(url)
    # run_trial mutates state in place, so a raising trial keeps its results
    state, root = {}, None
    try:
        # Make the folder first, so even an unresolvable target has an error.json
        root, state = trial.make_trial(url, run_dir, args.chromium)
        entry["trial_dir"] = str(root.relative_to(run_dir))
        # Lets the parent find this folder if the worker dies
        dir_note.write_text(entry["trial_dir"], encoding="utf-8")
        # Checked before launching Chromium
        gai = no_address_error(state["target_host"])
        if gai:
            state["outcome"] = "target_unresolvable"
            state["gai_error"] = GAI_ERROR_NAMES.get(gai.errno, str(gai.errno))
            state["gai_message"] = str(gai)
        else:
            trial.run_trial(root, state, args.probe, args.command == "policy")
    except Exception as error:
        entry["error"] = error_text(error)
        entry["incomplete"] = True
        state["trial_exception"] = {"type": type(error).__name__,
                                    "message": str(error),
                                    # Frames only; the message is already above
                                    "traceback": "".join(traceback.format_tb(error.__traceback__))}
        # "failed" only where nothing was measured
        if state.get("outcome") in (None, "started"):
            state["outcome"] = "failed"
    # Modes that raised inside a trial that did not
    if state.get("errors") and entry["error"] is None:
        entry["error"] = "; ".join(state["errors"])[:ERROR_CHARS]
        entry["incomplete"] = True
    entry["outcome"] = state.get("outcome")
    # The same fields error.json carries
    fields = trial.error_fields(state)
    entry.update(fields)
    entry["document_status"] = state.get("document_status")
    entry["navigation_error"] = state.get("navigation_error")
    entry["consent"] = state.get("consent")
    if root is not None:
        entry["error_file"] = trial.write_error_file(root, state, fields)
    policy = state.get("policy") or {}
    entry["failure_fraction"] = policy.get("failure_fraction")
    entry["success_fraction"] = policy.get("success_fraction")
    # What each probe mode concluded and spent, per policy
    entry["modes"] = state.get("mode_results") or {}
    entry["redirect_chain"] = compact_chain(state.get("redirect_chain"))
    # Closes the watchdog had to break; details are in error.json
    entry["close_wedges"] = len(state.get("close_wedges") or [])
    # session:stage:signal per stuck close
    entry["close_wedge_kinds"] = [f"{w['session']}:{w['stage']}:{w['signal']}"
                                  for w in state.get("close_wedges") or []]
    entry["landing"] = landing_entry(state)
    entry["hops"] = hop_entries(state)
    entry["discovered"] = discovered_entries(state)
    return entry


# Redirect chain as host and status per hop
def compact_chain(chain: list[dict] | None) -> list[dict] | None:
    if chain is None:
        return None
    return [{"host": urlsplit(hop["url"]).hostname, "status": hop["status"]}
            for hop in chain]


# Where the navigation landed and its outcome, or None if it stayed put
def landing_entry(state: dict) -> dict | None:
    landing = state.get("landing")
    if not landing:
        return None
    return state.get("landing_result") or trial.landing_not_run(landing)


# Each cross-site intermediate hop with a policy, and its outcome
def hop_entries(state: dict) -> list[dict]:
    return state.get("hop_results") or [trial.landing_not_run(h) for h in state.get("hops") or []]


# A target's line opens before its trial and is closed by its outcome
def entry_head(index: int, total: int, host: str) -> str:
    return f"[{index}/{total}] {host} ... "


# Every policy of an entry as (label, modes): target, landing, hops, third parties
def policy_rows(host: str, entry: dict) -> list[tuple[str, dict]]:
    landing = entry.get("landing")
    rows = [(host, entry.get("modes") or {})]
    if landing:
        rows.append((landing["host"] + " (redirect)", landing["modes"]))
    rows += [(h["host"] + " (hop)", h["modes"]) for h in entry.get("hops") or []]
    # A host stored under both NAKs prints twice, so tag the cross-site row
    discovered = entry.get("discovered") or []
    # And one stored under two sites with the same bit is tagged with its site
    pairs = Counter((d["host"], d.get("nak_is_cross_site")) for d in discovered)
    rows += [(d["host"] + (" (cross_site)" if d.get("nak_is_cross_site") else "")
              + (f" (site {d.get('nak_site_host')})"
                 if pairs[(d["host"], d.get("nak_is_cross_site"))] > 1 else ""), d["modes"])
             for d in discovered]
    return rows


# What closes a target's line
def format_entry(host: str, entry: dict) -> list[str]:
    lines = [str(entry["outcome"])]
    for policy_host, modes in policy_rows(host, entry):
        detail = ("  ".join(f"{m}={r['outcome']}" for m, r in modes.items()) if modes
                  else "not probed")
        lines.append(f"        {policy_host}  {detail}")
    return lines


# Whole-run histograms for batch.json
def run_counts(batch: dict) -> dict:
    targets, third, errors, net, http = Counter(), Counter(), Counter(), Counter(), Counter()
    modes: dict[str, Counter] = {}
    incomplete = probes = carriers = 0
    redirects, landings, hops = Counter(), Counter(), Counter()
    wedges, wedge_kinds = 0, Counter()
    consent, consent_methods = Counter(), Counter()
    # Third-party-only targets don't count as having a usable policy
    usable = queued = absent = 0
    for entry in batch["trials"]:
        outcome = entry["outcome"]
        targets[str(outcome)] += 1
        if outcome is not None and outcome not in trial.NO_POLICY_OUTCOMES:
            usable += 1
        if outcome in trial.QUEUED_OUTCOMES:
            queued += 1
        # Targets that never served a page
        if outcome in trial.TARGET_ABSENT_OUTCOMES:
            absent += 1
        errors[entry.get("error_category") or "none"] += 1
        if entry.get("net_error"):
            net[entry["net_error"]] += 1
        if entry.get("http_status") is not None:
            http[str(entry["http_status"])] += 1
        incomplete += bool(entry.get("incomplete"))
        wedges += entry.get("close_wedges") or 0
        wedge_kinds.update(entry.get("close_wedge_kinds") or [])
        # none: no prompt found, found: found but the click failed, clicked
        prompt = entry.get("consent") or {}
        consent["clicked" if prompt.get("clicked") else "found" if prompt.get("found") else "none"] += 1
        if prompt.get("method"):
            consent_methods[prompt["method"]] += 1
        discovered = entry.get("discovered") or []
        carriers += bool(discovered)
        landing = entry.get("landing")
        redirects["none" if not landing
                  else "same_site" if landing["same_site"] else "cross_site"] += 1
        if landing:
            landings[str(landing["outcome"])] += 1
        for hop in entry.get("hops") or []:
            hops[str(hop["outcome"])] += 1
        # Every policy's modes, in one histogram per mode
        for _, record in policy_rows("", entry):
            for mode, result in record.items():
                modes.setdefault(mode, Counter())[result["outcome"]] += 1
                probes += result.get("probes_sent") or 0
        for row in discovered:
            third[str(row["outcome"])] += 1
    return {"targets": dict(targets),
            "targets_usable_policy": usable,
            "targets_queued": queued,
            "targets_never_answered": absent,
            "third_parties": dict(third),
            "third_parties_total": sum(third.values()),
            "third_parties_queued": sum(third[o] for o in trial.QUEUED_OUTCOMES),
            "targets_with_third_parties": carriers,
            "consent": dict(consent),
            "consent_methods": dict(consent_methods),
            "redirects": dict(redirects),
            "landing": dict(landings),
            "hops": dict(hops),
            "modes": {mode: dict(counter) for mode, counter in modes.items()},
            "error_categories": dict(errors),
            "net_errors": dict(net),
            "http_statuses": dict(http),
            "incomplete": incomplete,
            # Closes the watchdog had to break, run-wide
            "close_wedges": wedges,
            "close_wedge_kinds": dict(wedge_kinds),
            "probes_sent": probes}


# Targets and third parties are counted apart, read from batch["counts"]
def print_summary(batch: dict, targets: list[str]) -> None:
    counts = batch["counts"]
    absent = counts["targets_never_answered"]
    print(f"{len(targets)} target(s): {counts['targets_usable_policy']} usable policy, "
          f"{counts['targets_queued']} queued"
          f"{f', {absent} never answered' if absent else ''}  |  "
          f"third parties: {counts['third_parties_total']} on "
          f"{counts['targets_with_third_parties']} target(s), "
          f"{counts['third_parties_queued']} queued")


# The run's record: each trial journaled as it ends, batch.json rebuilt from it now and then
class RunRecord:
    def __init__(self, run_dir: Path, batch: dict, entries: dict[int, dict] | None = None):
        self.batch_path = run_dir / "batch.json"
        self.batch = batch
        # Finished trials by 1-based rank index, so batch.json keeps rank order
        self.entries = dict(entries or {})
        path = run_dir / JOURNAL_FILE
        # A line torn by an interrupt has no newline; start on a fresh one so the next record stays whole
        torn = False
        if path.exists() and path.stat().st_size:
            with path.open("rb") as handle:
                handle.seek(-1, os.SEEK_END)
                torn = handle.read(1) != b"\n"
        self.journal = path.open("a", encoding="utf-8")
        if torn:
            self.journal.write("\n")
        # Guards entries and the journal; held only for an append
        self.lock = threading.Lock()
        # One batch.json write at a time, outside the lock the workers share
        self.write_lock = threading.Lock()
        self.last_write = time.monotonic()

    # Journal a finished trial at once; rewrite batch.json only when the last write is old enough
    def add(self, index: int, entry: dict) -> None:
        line = json.dumps({"index": index, "entry": entry})
        with self.lock:
            # A trial ending after the interrupt was cut short: unrecorded, so --resume runs it again
            if self.journal.closed or STOPPING.is_set():
                return
            self.entries[index] = entry
            self.journal.write(line + "\n")
            self.journal.flush()
            os.fsync(self.journal.fileno())
        if time.monotonic() - self.last_write >= BATCH_WRITE_INTERVAL_S:
            self.write(wait=False)

    # batch.json in rank order; a mid-run write is skipped while another is in progress
    def write(self, finished: bool = False, wait: bool = True) -> None:
        if not self.write_lock.acquire(blocking=wait):
            return
        try:
            with self.lock:
                self.batch["trials"] = [self.entries[i] for i in sorted(self.entries)]
            if finished:
                self.batch["finished_utc"] = trial.utc_now()
                self.batch["counts"] = run_counts(self.batch)
            trial.write_json(self.batch_path, self.batch)
            self.last_write = time.monotonic()
        finally:
            self.write_lock.release()

    def close(self) -> None:
        self.journal.close()


# A new run directory and its record
def new_run(args, targets: list[str]) -> tuple[Path, RunRecord]:
    run_dir = trial.make_run_dir()
    record = RunRecord(run_dir, batch_header(args, targets))
    # Written at once, so even a run killed in its first trial names its targets
    record.write()
    return run_dir, record


# A worker_crash entry from a stopped worker, or one started after its namespace was torn down;
# both were recorded so before the interrupt handling existed, and neither measured anything
def stopped_worker(entry: dict) -> bool:
    error = entry.get("error") or ""
    match = re.match(r"worker exited (-?\d+)", error)
    return (entry.get("error_category") == "worker_crash" and match is not None
            and (int(match[1]) in INTERRUPTED_RETURNCODES or "Cannot open network namespace" in error))


# Finished trials of an earlier run by index: its journal, else (older runs) its batch.json
def finished_entries(run_dir: Path, batch: dict) -> dict[int, dict]:
    journal = run_dir / JOURNAL_FILE
    entries: dict[int, dict] = {}
    if journal.exists():
        for line in journal.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                # The last line can be torn by the interrupt
                continue
            entries[record["index"]] = record["entry"]
    else:
        position = {url: index for index, url in enumerate(batch["targets"], start=1)}
        for entry in batch.get("trials") or []:
            if entry.get("target_url") in position:
                entries[position[entry["target_url"]]] = entry
    # A stopped worker measured nothing, so its target runs again
    return {index: entry for index, entry in entries.items() if not stopped_worker(entry)}


# Reopen an unfinished run; refuse when anything that shapes a trial has changed since it started
def resume_run(args) -> tuple[Path, RunRecord, list[str]]:
    run_dir = Path(args.resume)
    try:
        batch = json.loads((run_dir / "batch.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(f"--resume: cannot read {run_dir / 'batch.json'}: {error}")
    if batch.get("finished_utc"):
        raise SystemExit(f"--resume: {run_dir} finished at {batch['finished_utc']}; nothing to resume.")
    current = batch_header(args, batch["targets"])["config"]
    changed = [f"{key}: run has {batch['config'].get(key)!r}, now {current[key]!r}"
               for key in RESUME_CONFIG_KEYS if batch["config"].get(key) != current[key]]
    if batch.get("command") != args.command:
        changed.append(f"subcommand: run has {batch.get('command')!r}, now {args.command!r}")
    if batch.get("probe_sequence") != args.probe:
        changed.append(f"--probe: run has {batch.get('probe_sequence')!r}, now {args.probe!r}")
    if changed:
        raise SystemExit("--resume: the run would continue under a different method:\n  " + "\n  ".join(changed))

    entries = finished_entries(run_dir, batch)
    # A worker that finished after the parent stopped left its entry on disk
    recovered = []
    for path in sorted(run_dir.glob(".entry-*.json")):
        index = int(path.stem.split("-")[1])
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if index not in entries:
            entries[index] = entry
            recovered.append(index)
    # Folders no finished trial owns were cut short; their targets run again, in a new folder
    owned = {entry.get("trial_dir") for entry in entries.values()}
    abandoned = sorted(p.name for p in run_dir.iterdir()
                       if p.is_dir() and not p.name.startswith(".") and p.name not in owned)

    journaled = (run_dir / JOURNAL_FILE).exists()
    record = RunRecord(run_dir, batch, entries)
    # Recovered entries, and a pre-journal run's whole record, go into the journal now, so a second
    # interrupt cannot lose them
    for index in (recovered if journaled else sorted(entries)):
        record.add(index, entries[index])
    for note in list(run_dir.glob(".entry-*.json")) + list(run_dir.glob(".dir-*")):
        note.unlink(missing_ok=True)
    batch.setdefault("resumes", []).append({
        "resumed_utc": trial.utc_now(), "workers": args.workers,
        "chromium": args.chromium, "already_finished": len(entries),
        "recovered_from_worker": recovered, "abandoned_trial_dirs": abandoned})
    record.write()
    if abandoned:
        print(f"Re-running {len(abandoned)} interrupted trial(s); their folders are kept, and any "
              f"profile/ left in them still holds cookies: {', '.join(abandoned)}", file=sys.stderr)
    return run_dir, record, batch["targets"]


# One trial in a worker subprocess; the entry comes back via a file
def run_one_in_slot(slot, index: int, url: str, run_dir: Path, args) -> dict:
    entry_out = run_dir / f".entry-{index}.json"
    dir_note = run_dir / f".dir-{index}"
    argv = slot.argv_prefix() + [
        sys.executable, "-m", "worker",
        "--url", url, "--run-dir", str(run_dir), "--entry-out", str(entry_out),
        "--dir-out", str(dir_note),
        "--chromium", args.chromium, "--probe", args.probe, "--command", args.command]
    done = subprocess.run(argv, cwd=Path(__file__).parent,
                          capture_output=True, text=True)
    try:
        entry = json.loads(entry_out.read_text(encoding="utf-8"))
        entry_out.unlink(missing_ok=True)
        dir_note.unlink(missing_ok=True)
        return entry
    except (OSError, ValueError):
        pass
    if done.returncode in INTERRUPTED_RETURNCODES:
        raise TrialInterrupted(url)
    # No entry: the worker never got far enough to measure anything
    detail = (done.stderr or done.stdout).strip().splitlines()
    entry = bare_entry(url, "failed",
                       f"worker exited {done.returncode}: "
                       f"{detail[-1] if detail else 'no output'}")
    entry["error_category"] = "worker_crash"
    record_worker_crash(crash_dir(run_dir, url, dir_note), run_dir, url, done, entry)
    return entry


# The crashed trial's own folder if the worker made one, else a newly claimed one
def crash_dir(run_dir: Path, url: str, dir_note: Path) -> Path:
    try:
        root = run_dir / dir_note.read_text(encoding="utf-8").strip()
        dir_note.unlink(missing_ok=True)
        if root.is_dir():
            return root
    except OSError:
        pass
    return trial.claim_trial_dir(run_dir, urlsplit(url).hostname)


# Leave an error.json for a worker that died before returning an entry
def record_worker_crash(root: Path, run_dir: Path, url: str, done, entry: dict) -> None:
    path = root / trial.ERROR_FILE
    # Keep whatever the worker wrote, and add the crash to it
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        record = {"target_url": url, "outcome": "failed", "written_utc": trial.utc_now()}
    record["error_category"] = "worker_crash"
    record["worker_crash"] = {"returncode": done.returncode,
                              "stderr": (done.stderr or "")[-4000:],
                              "stdout": (done.stdout or "")[-4000:]}
    trial.write_json(path, record)
    entry["trial_dir"] = str(root.relative_to(run_dir))
    entry["error_file"] = trial.ERROR_FILE


# One trial per target, `workers` at a time, each in its own namespace
def run_trials(run_dir: Path, record: RunRecord, targets: list[str], args) -> None:
    print(f"Run: {run_dir}", flush=True)
    todo = [(i, url) for i, url in enumerate(targets, start=1) if i not in record.entries]

    slots = [netns.Slot(index) for index in range(args.workers)]
    lock = threading.Lock()
    available = list(slots)

    def one(index: int, url: str) -> None:
        slot = None
        try:
            with lock:
                slot = available.pop()
            entry = run_one_in_slot(slot, index, url, run_dir, args)
        except TrialInterrupted:
            return
        except Exception as error:
            entry = bare_entry(url, "failed", error_text(error))
        finally:
            if slot is not None:
                with lock:
                    available.append(slot)
        host = urlsplit(url).hostname
        lines = format_entry(host, entry)
        with lock:
            # One write, so a block reaches stdout whole
            print(entry_head(index, len(targets), host) + "\n".join(lines), flush=True)
            if entry["error"]:
                print(f"  {entry['error'].splitlines()[0]}", file=sys.stderr)
        # Outside the console lock: a batch.json rewrite must not hold up the other workers
        record.add(index, entry)

    try:
        with netns.Nat():
            try:
                for slot in slots:
                    slot.setup()
                    # Fail once, before any trial, rather than per target
                    slot.verify()
                pool = ThreadPoolExecutor(max_workers=args.workers)
                try:
                    for n, (index, url) in enumerate(todo, start=1):
                        pool.submit(one, index, url)
                        # Stagger only the first wave; after that the pool paces itself
                        if n < args.workers:
                            time.sleep(TARGET_DELAY_MS / 1000)
                    pool.shutdown(wait=True)
                except BaseException:
                    # Queued targets never start: their namespaces are about to be torn down
                    STOPPING.set()
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise
            finally:
                for slot in slots:
                    slot.teardown()
    except BaseException:
        # An interrupted run still leaves a complete, unfinished batch.json
        record.write()
        raise
    finally:
        record.close()
    record.write(finished=True)
    print_summary(record.batch, targets)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--chromium", default="/usr/bin/chromium-browser",
                        help="path to the Chromium executable (apt installs it as /usr/bin/chromium)")
    parser.add_argument("--probe", "--fault", choices=list(trial.PROBE_SEQUENCES),
                        default=trial.DEFAULT_SEQUENCE,
                        help="which probe modes to run")
    parser.add_argument("--workers", type=int, default=1, metavar="N",
                        help="trials to run at once, each in its own network namespace (default: 1). Needs root")
    subcommands = parser.add_subparsers(dest="command", required=False)
    for name, blurb in (("policy", "session 1 only: install and record the policy"),
                        ("run", "both sessions")):
        sub = subcommands.add_parser(name, help=blurb)
        targets = sub.add_mutually_exclusive_group()
        targets.add_argument("--domain", metavar="TARGET",
                             help="one target: a bare domain, or a complete https:// URL")
        for list_name, (path, _, _) in RANKED_LISTS.items():
            targets.add_argument(f"--{list_name}", type=int, metavar="N",
                                 help=f"trial the N highest-ranked entries of {path}, one trial each")
        targets.add_argument("--resume", metavar="RUN_DIR",
                             help="continue an unfinished run (nel_trials/<timestamp>Z) with its own targets, "
                                  "skipping the trials it finished")
    parser.set_defaults(command="run", domain=None, resume=None, **dict.fromkeys(RANKED_LISTS))
    return parser


# Argument handling
def dispatch(args) -> None:
    lists = [name for name in RANKED_LISTS if getattr(args, name) is not None]
    flags = " or ".join(f"--{name} N" for name in RANKED_LISTS)
    # Exactly one target source, and never a default (invariant 3)
    if bool(args.domain) + len(lists) + bool(args.resume) != 1:
        raise SystemExit(f"Give exactly one of --domain TARGET, {flags} or --resume RUN_DIR.")
    list_name = lists[0] if lists else None
    count = getattr(args, list_name) if list_name else None
    if count is not None and count < 1:
        raise SystemExit(f"--{list_name} must be at least 1.")
    if args.workers < 1:
        raise SystemExit("--workers must be at least 1.")

    # Every trial runs in a namespace; Slot.verify() then checks nft inside each one
    why = netns.available()
    if why:
        raise SystemExit(f"Trials run in network namespaces, which are unavailable: {why}")

    # One target is one trial, so nothing to parallelise
    if args.domain:
        args.workers = 1
        targets = [normalise_target(args.domain)]
        run_dir, record = new_run(args, targets)
    elif args.resume:
        run_dir, record, targets = resume_run(args)
        remaining = len(targets) - len(record.entries)
        args.workers = max(1, min(args.workers, remaining))
        # Say how many origins this will contact before contacting any
        print(f"Resuming {run_dir}: {len(record.entries)} of {len(targets)} target(s) finished, "
              f"{remaining} to go, command={args.command}, probe={args.probe}, "
              f"workers={args.workers}", flush=True)
    else:
        targets, source = read_ranked_list(list_name, count)
        args.target_source = source
        args.workers = min(args.workers, len(targets))
        # Say how many origins this will contact before contacting any
        print(f"Ranked list: {source['file']} ({list_name}) -- top {count}, "
              f"{len(targets)} target(s), command={args.command}, probe={args.probe}, "
              f"workers={args.workers}", flush=True)
        run_dir, record = new_run(args, targets)
    run_trials(run_dir, record, targets, args)


def main() -> None:
    args = build_parser().parse_args()
    started = time.monotonic()
    # A dropped SSH session (SIGHUP) or a kill (SIGTERM) cleans up like Ctrl-C does
    for signum in INTERRUPT_SIGNALS:
        signal.signal(signum, interrupt)

    def elapsed(marker: str = "") -> None:
        print(f"\nElapsed: {timedelta(seconds=round(time.monotonic() - started))}{marker}")

    try:
        dispatch(args)
    except SystemExit:
        # A config or usage failure aborts early
        raise
    except BaseException:
        # A crash or Ctrl-C still reports its runtime, marked incomplete
        elapsed(" (incomplete)")
        raise
    else:
        elapsed()


if __name__ == "__main__":
    main()
