"""Does Chromium still report under a NEL policy received 48+ hours ago? Install once, probe now and later."""

import argparse
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# The lab's own launch, probe and NEL parsing, reused as is
REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
import browser  # noqa: E402
import nel  # noqa: E402
import trial  # noqa: E402

RUNS = Path(__file__).resolve().parent / "runs"
MODE = "dns_unresolved"
# Probes per profile; at failure_fraction 1.0 one is enough, a few rule out a fluke
PROBES = 3
# The staleness window being tested
MIN_HOURS = 48
# control is probed at install and again later; aged is probed only once it is old
PROFILES = ("control", "aged")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, default=str) + "\n")


def read_json(path: Path):
    return json.loads(path.read_text())


# The probed host's own stored policy, with its times decoded
def own_policy(store: dict, host: str) -> dict | None:
    row = nel.own_row(store, host)
    if row is None:
        return None
    return {**row,
            "expires_utc": datetime.fromtimestamp(nel.expiry_unix_seconds(row["expires_us_since_epoch"]),
                                                  timezone.utc).isoformat(),
            "last_access_utc": datetime.fromtimestamp(nel.expiry_unix_seconds(row["last_access_us_since_epoch"]),
                                                      timezone.utc).isoformat()}


# Session 1: one real navigation installs the policy; the profile is then copied per arm
def install(args) -> Path:
    run = RUNS / now_utc().strftime("%Y%m%dT%H%M%SZ")
    run.mkdir(parents=True)
    seed = run / "profile-seed"
    url = f"https://{args.domain}/"
    version, version_line = browser.chromium_version(args.chromium)
    print(f"run {run.name}: installing the policy from {url} (Chromium {version})")

    with browser.driver() as pw:
        navigation = browser.collect_headers(
            pw, browser.Launch(profile=seed, executable=args.chromium, netlog=run / "netlog-install.json"),
            screenshot=run / "install-screenshot.png", url=url, settle_ms=trial.SETTLE_MS)
    responses = nel.merge_responses(navigation["responses"], nel.netlog_responses(run / "netlog-install.json"))
    store = nel.read_policy_store(seed, run / "store-install")
    policy = own_policy(store, args.domain)
    if policy is None:
        sys.exit(f"{args.domain} has no stored policy of its own; nothing to test (see store-install/)")
    # Every collector the profile knows, all blackholed while probing
    collectors = trial.trial_collector_hosts(store, nel.headers_by_host(responses))
    # A cached page or service worker could answer a probe instead of the network
    trial.clear_profile_caches(seed)
    for arm in PROFILES:
        shutil.copytree(seed, run / f"profile-{arm}")
    shutil.rmtree(seed)

    write_json(run / "install.json", {
        "domain": args.domain, "installed_utc": now_utc().isoformat(), "chromium": args.chromium,
        "chromium_version": version, "chromium_version_line": version_line,
        "final_url": navigation["final_url"], "navigation_error": navigation["error"],
        "policy": policy, "collector_hosts": collectors, "mode": MODE, "probes_per_profile": PROBES})
    print(f"policy stored: failure_fraction {policy['failure_fraction']}, expires {policy['expires_utc']}; "
          f"{len(collectors)} collector hosts blackholed")

    # The control arm proves the probe queues a report while the policy is fresh
    write_json(run / "results.json", [])
    probe(run, "control", args.chromium)
    return run


# Session 2: probe one arm's profile; DNS fails before any connection, so the policy is never refreshed
def probe(run: Path, arm: str, chromium: str) -> dict:
    meta = read_json(run / "install.json")
    profile = run / f"profile-{arm}"
    started = now_utc()
    hours = (started - datetime.fromisoformat(meta["installed_utc"])).total_seconds() / 3600
    label = f"{arm}-{started.strftime('%Y%m%dT%H%M%SZ')}"
    out = run / f"probe-{label}"
    out.mkdir()

    store = nel.read_policy_store(profile, out / "store-before")
    policy = own_policy(store, meta["domain"])
    version, _ = browser.chromium_version(chromium)
    # The probed host and every collector resolve nowhere: nothing leaves the machine
    rule = trial.resolver_rules(sorted({meta["domain"], *meta["collector_hosts"]}))
    urls = [trial.probe_url(f"https://{meta['domain']}/", MODE, f"{MODE}-{arm}-{i}") for i in range(1, PROBES + 1)]
    spec = browser.Launch(profile=profile, executable=chromium, netlog=out / "netlog.json", resolver_rule=rule)
    with browser.driver() as pw:
        failed = browser.probe_batch(pw, spec, urls, trial.SETTLE_MS)

    netlog = nel.load_netlog(out / "netlog.json")
    reports = nel.queued_reports(nel.reporting_blocks(netlog)) if netlog else None
    write_json(out / "queued-reports.json", reports)
    wanted = nel.comparable_urls(urls)
    evidence = [r for r in reports or [] if nel.is_evidence(r, wanted)]
    result = {
        "profile": arm, "probed_utc": started.isoformat(), "hours_since_install": round(hours, 2),
        "chromium_version": version, "same_chromium_as_install": version == meta["chromium_version"],
        "policy_in_store": policy is not None,
        "policy_expired": policy is not None and datetime.fromisoformat(policy["expires_utc"]) <= started,
        "last_access_before_utc": policy and policy["last_access_utc"],
        "hours_since_last_access": policy and round(
            (started - datetime.fromisoformat(policy["last_access_utc"])).total_seconds() / 3600, 2),
        "probes_sent": len(failed), "probes_failed_as_intended": sum(failed),
        "netlog_readable": netlog is not None, "reports_queued": None if reports is None else len(reports),
        "evidence_reports": len(evidence),
        "evidence_types": sorted({(r.get("body") or {}).get("type") for r in evidence}),
        "verdict": verdict(netlog, policy, failed, evidence),
        "artefacts": out.name,
    }
    write_json(out / "result.json", result)
    results = read_json(run / "results.json")
    write_json(run / "results.json", results + [result])
    print(f"  {arm:8} {hours:7.1f} h after install: {result['verdict']} "
          f"({len(evidence)} evidence report(s), {sum(failed)}/{len(failed)} probes failed as intended)")
    return result


# One word per probe: the reading the staleness question needs
def verdict(netlog, policy, failed, evidence) -> str:
    if netlog is None:
        return "instrument_failure_netlog_unreadable"
    if policy is None:
        return "policy_gone_from_store"
    if not failed or not all(failed):
        return "instrument_failure_probe_did_not_fail"
    return "report_queued" if evidence else "no_report_queued"


# The newest run, or the one named
def pick_run(name: str | None) -> Path:
    if name:
        return RUNS / name
    runs = sorted(p for p in RUNS.iterdir() if (p / "install.json").exists()) if RUNS.exists() else []
    if not runs:
        sys.exit("no run yet: run `install` first")
    return runs[-1]


def cmd_probe(args) -> None:
    run = pick_run(args.run)
    meta = read_json(run / "install.json")
    hours = (now_utc() - datetime.fromisoformat(meta["installed_utc"])).total_seconds() / 3600
    if hours < args.min_hours and not args.force:
        ready = datetime.fromisoformat(meta["installed_utc"]).timestamp() + args.min_hours * 3600
        sys.exit(f"run {run.name} is {hours:.1f} h old; probe from "
                 f"{datetime.fromtimestamp(ready, timezone.utc):%Y-%m-%d %H:%M} UTC, or pass --force")
    print(f"run {run.name}: probing {hours:.1f} h after install")
    for arm in PROFILES:
        probe(run, arm, args.chromium)
    if args.final:
        # The profiles hold real cookies; the store copies and NetLogs stay
        for arm in PROFILES:
            shutil.rmtree(run / f"profile-{arm}", ignore_errors=True)
        print("profiles deleted")


def cmd_status(args) -> None:
    run = pick_run(args.run)
    meta = read_json(run / "install.json")
    print(f"run {run.name}: {meta['domain']} installed {meta['installed_utc']} "
          f"(Chromium {meta['chromium_version']}); policy expires {meta['policy']['expires_utc']}")
    for r in read_json(run / "results.json"):
        print(f"  {r['probed_utc'][:19]}Z  {r['profile']:8} {r['hours_since_install']:7.1f} h  "
              f"last access {r['hours_since_last_access']} h ago  {r['verdict']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", default="/usr/bin/chromium-browser", help="Chromium binary")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("install", help="install the policy (one real request) and probe the control arm")
    p.add_argument("--domain", default="cloudflare.com")
    p = sub.add_parser("probe", help="probe both arms of a run once it is old enough")
    p.add_argument("--run", help="run id under runs/; default the newest")
    p.add_argument("--min-hours", type=float, default=MIN_HOURS)
    p.add_argument("--force", action="store_true", help="probe before --min-hours")
    p.add_argument("--final", action="store_true", help="delete the profiles afterwards")
    p = sub.add_parser("status", help="print a run's install and every probe result")
    p.add_argument("--run")
    args = parser.parse_args()
    started = time.monotonic()
    {"install": install, "probe": cmd_probe, "status": cmd_status}[args.command](args)
    print(f"Elapsed: {time.monotonic() - started:.1f}s")


if __name__ == "__main__":
    main()
