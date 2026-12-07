"""Does NEL trim the referrer itself, or only follow the page's Referrer-Policy? One install, one probe per policy."""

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
import fault_server  # noqa: E402
import nel  # noqa: E402
import trial  # noqa: E402

RUNS = Path(__file__).resolve().parent / "runs"
MODE = "dns_unresolved"
# Probes per arm; at failure_fraction 1.0 one is enough, a few rule out a fluke
PROBES = 3
# Referrer-Policy the stub page sends per arm; None sends no header, as the crawls did
ARMS = {"default": None, "unsafe-url": "unsafe-url", "no-referrer": "no-referrer"}
# Our own path on the target's site, served by the stub; every URL part set, to see which the referrer keeps
PAGE_PATH = "/nel-lab/page?nel_ref=page#nel-ref"


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, default=str) + "\n")


# The stub as the lab serves it, plus this arm's Referrer-Policy; only documents reach it under dns_unresolved
class PolicyHandler(fault_server.FaultHandler):
    def end_headers(self):
        if self.server.referrer_policy:
            self.send_header("Referrer-Policy", self.server.referrer_policy)
        super().end_headers()


# Which part of the page URL a referrer kept
def referrer_kind(referrer: str | None, page_url: str) -> str:
    if not referrer:
        return "empty"
    if referrer == nel.strip_fragment(page_url):
        return "full_url"
    if referrer == "/".join(page_url.split("/")[:3]) + "/":
        return "origin"
    return "other"


# Session 1: one real navigation installs the policies; pick a same-site third-party one
def install(args, run: Path) -> tuple[Path, dict, list[str]]:
    profile = run / "profile"
    url = f"https://{args.domain}/"
    version, _ = browser.chromium_version(args.chromium)
    print(f"run {run.name}: installing policies from {url} (Chromium {version})")
    with browser.driver() as pw:
        navigation = browser.collect_headers(
            pw, browser.Launch(profile=profile, executable=args.chromium, netlog=run / "netlog-install.json"),
            screenshot=run / "install-screenshot.png", url=url, settle_ms=trial.SETTLE_MS)
    responses = nel.merge_responses(navigation["responses"], nel.netlog_responses(run / "netlog-install.json"))
    store = nel.read_policy_store(profile, run / "store-install")
    # The fetch paths only; a cross-site row first, since its referrer is our own frame's URL
    rows = [r for r in nel.discovered_policies(store, args.domain)
            if r["path"] in ("subresource", "cross_site") and r["nak_site_host"]
            and (args.host in (None, r["origin_host"]))]
    if not rows:
        sys.exit(f"{args.domain} stored no third-party policy{f' for {args.host}' if args.host else ''}")
    row = max(rows, key=lambda r: (r["path"] == "cross_site", r["failure_fraction"] or 0))
    # Every collector the profile knows, all blackholed while probing
    collectors = trial.trial_collector_hosts(store, nel.headers_by_host(responses))
    # A cached page or service worker could answer instead of the stub
    trial.clear_profile_caches(profile)
    print(f"probing {row['origin_host']} under {row['nak_site_host']} ({row['path']}) "
          f"(failure_fraction {row['failure_fraction']}); {len(collectors)} collector hosts blackholed")
    write_json(run / "install.json", {
        "domain": args.domain, "installed_utc": now_utc().isoformat(), "chromium": args.chromium,
        "chromium_version": version, "final_url": navigation["final_url"],
        "navigation_error": navigation["error"], "policy": row, "collector_hosts": collectors,
        "mode": MODE, "probes_per_arm": PROBES})
    return profile, row, collectors


# Session 2: one arm; the stub sends this arm's policy, the probe dies in DNS, the referrer is read off the report
def probe(pw, run: Path, profile: Path, row: dict, collectors: list[str], chromium: str,
          arm: str, policy: str | None) -> dict:
    out = run / f"probe-{arm}"
    out.mkdir()
    page_host = row["nak_site_host"]
    page_url = f"https://{page_host}{PAGE_PATH}"
    cross = row["path"] == "cross_site"
    # The document the fetch runs in, whose URL the referrer comes from: the lab's frame on the cross-site path
    source_url = trial.FRAME_URL if cross else page_url
    documents = [page_host] + ([fault_server.FRAME_HOST] if cross else [])
    urls = [trial.probe_url(f"https://{row['origin_host']}/", MODE, f"{MODE}-{arm}-{i}")
            for i in range(1, PROBES + 1)]
    server = fault_server.FaultServer(404, documents)
    try:
        server.server.referrer_policy = policy
        server.server.RequestHandlerClass = PolicyHandler
        # The probed host and every collector resolve nowhere; the documents resolve to the stub
        rule = trial.resolver_rules(sorted({row["origin_host"], *collectors}), None, documents)
        spec = browser.Launch(profile=profile, executable=chromium, netlog=out / "netlog.json",
                              resolver_rule=rule, spki_pin=server.spki, public_port=fault_server.FAULT_PORT)
        if cross:
            failed = browser.probe_batch_cross_site(pw, spec, page_url, trial.FRAME_URL, urls,
                                                    trial.SETTLE_MS, trial.PROBE_TIMEOUT_MS)
        else:
            failed = browser.probe_batch_subresource(pw, spec, page_url, urls,
                                                     trial.SETTLE_MS, trial.PROBE_TIMEOUT_MS)
    finally:
        server.stop()

    netlog = nel.load_netlog(out / "netlog.json")
    reports = nel.queued_reports(nel.reporting_blocks(netlog)) if netlog else None
    write_json(out / "queued-reports.json", reports)
    evidence = [r for r in reports or [] if nel.is_evidence(r, nel.comparable_urls(urls))]
    # Readback: the Referrer-Policy the fetching document actually arrived with
    source = source_url.split("?")[0]
    served = [r["headers"].get("referrer-policy") for r in nel.netlog_responses(out / "netlog.json")
              if r["url"].startswith(source)]
    referrers = sorted({(r.get("body") or {}).get("referrer") for r in evidence}, key=str)
    result = {
        "arm": arm, "path": row["path"], "referrer_policy_sent": policy, "referrer_policy_served": served,
        "page_url": page_url, "source_url": source_url, "probes_sent": len(failed),
        "probes_failed_as_intended": sum(failed), "netlog_readable": netlog is not None,
        "evidence_reports": len(evidence), "referrers": referrers,
        "referrer_kinds": sorted({referrer_kind(r, source_url) for r in referrers}),
        "verdict": verdict(netlog, failed, evidence, served, policy),
    }
    write_json(out / "result.json", result)
    print(f"  {arm:12} {result['verdict']}: referrer {referrers} "
          f"({len(evidence)} evidence report(s), {sum(failed)}/{len(failed)} probes failed as intended)")
    return result


# One word per arm: whether the referrer can be read at all
def verdict(netlog, failed, evidence, served, policy) -> str:
    if netlog is None:
        return "instrument_failure_netlog_unreadable"
    if not served or any(s != policy for s in served):
        return "instrument_failure_policy_not_served"
    if not failed or not all(failed):
        return "instrument_failure_probe_did_not_fail"
    return "report_queued" if evidence else "no_report_queued"


def cmd_run(args) -> None:
    run = RUNS / now_utc().strftime("%Y%m%dT%H%M%SZ")
    run.mkdir(parents=True)
    profile, row, collectors = install(args, run)
    try:
        results = []
        with browser.driver() as pw:
            for arm, policy in ARMS.items():
                results.append(probe(pw, run, profile, row, collectors, args.chromium, arm, policy))
        write_json(run / "results.json", results)
    finally:
        # The profile holds real cookies; the store copy and NetLogs stay
        shutil.rmtree(profile, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", default="/usr/bin/chromium-browser", help="Chromium binary")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run", help="install (one real request), then probe once per Referrer-Policy")
    p.add_argument("--domain", default="microsoft.com")
    p.add_argument("--host", help="third-party host to probe; default the stored one with the highest failure rate")
    args = parser.parse_args()
    started = time.monotonic()
    {"run": cmd_run}[args.command](args)
    print(f"Elapsed: {time.monotonic() - started:.1f}s")


if __name__ == "__main__":
    main()
