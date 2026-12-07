"""One trial: session 1 installs a policy, session 2 probes for a queued report."""

import contextlib
import json
import math
import os
import re
import shutil
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import browser
import fault_server
import firewall
import nel

# Batches per mode
MAX_FAULT_BATCHES = 10

# Probe cap per batch; bounded by time, since queued reports age out
MAX_BATCH_PROBES = 10_000

# Every mode in the order a full run walks them
MODES = ["dns_unresolved", "tcp_reset", "http_error", "success"]

# Each mode on its own, plus "all" for the whole sequence
PROBE_SEQUENCES = {mode: [mode] for mode in MODES}
PROBE_SEQUENCES["all"] = MODES

DEFAULT_SEQUENCE = "all"

# Modes that induce their fault with nftables
FIREWALL_MODES = {"tcp_reset", "http_error", "success"}

# What each redirect mode has the fault server answer with
REDIRECT_STATUS = {"http_error": 404, "success": 200}

# The one mode whose evidence is body.type "ok"
EXPECT_OK = {"success"}

# Modes whose probes are expected to fail outright at the network layer
EXPECT_PROBE_FAILURE = {"dns_unresolved", "tcp_reset"}

# success is sampled by success_fraction, every fault by failure_fraction
def rate_key(mode: str) -> str:
    return "success_fraction" if mode == "success" else "failure_fraction"

# How much of an error is kept in a trial's batch.json entry
ERROR_CHARS = 500

# Where trials are written
TRIAL_ROOT = Path("nel_trials")

# Pause before closing a batch
SETTLE_MS = 1_000

# Timeout for one subresource probe's fetch
PROBE_TIMEOUT_MS = 5_000

# Pause between batches of a mode
RETRY_DELAY_MS = 1_000

# Consecutive no-op batches before a mode gives up
MAX_UNBEHAVED_BATCHES = 3

# Outcomes that mean the instrument failed
INSTRUMENT_FAILURES = {
    "netlog_unreadable",
    "no_reporting_info_in_netlog",
    "blocked_before_network",
    "probe_stalled",
    "rule_lapsed",
    # The pin did not match the policy's address, so the fault was not induced
    "address_mismatch",
    # A host session 2 does not serve answered the page: a real request went out
    "foreign_traffic",
}

# Outcomes a batch can show after a stuck close, and that one retry may recover
WEDGE_RETRY_OUTCOMES = {"netlog_unreadable", "no_reporting_info_in_netlog"}

# Profile state session 1 left that can make session 2 load a real page
PROFILE_CACHES = ("Cache", "Code Cache", "Service Worker")

# Outcomes that end a mode's loop early
MODE_ENDING_OUTCOMES = INSTRUMENT_FAILURES | {"policy_expired"}

# Evidence outcomes, in select_result's preference order
QUEUED_OUTCOMES = ("network_error_queued", "ok_report_queued")

# Target outcomes that mean it had no usable policy
NO_POLICY_OUTCOMES = ("no_policy_header", "no_policy_header_third_party_found",
                      "policy_header_unparseable",
                      "policy_header_unparseable_third_party_found",
                      "policy_without_collector",
                      "policy_without_collector_third_party_found",
                      "store_unreliable",
                      "target_unresolvable", "target_unreachable", "failed")

# The two outcomes for a target that never served a page
TARGET_ABSENT_OUTCOMES = ("target_unresolvable", "target_unreachable")

# Session 1 outcomes that session 2 can follow
PROBEABLE_OUTCOMES = ("policy_recorded", "no_policy_header_third_party_found",
                      "policy_header_unparseable_third_party_found",
                      "policy_without_collector_third_party_found")


def queued_outcome(mode: str) -> str:
    return "ok_report_queued" if mode in EXPECT_OK else "network_error_queued"

# Whether a stored policy has lapsed
def policy_expired(expires_at: float | None) -> bool:
    return expires_at is not None and time.time() >= expires_at

# On every probe URL, to see whether it survives into the report
PROBE_FRAGMENT = "nel"

# The local document a cross-site batch nests; every URL part set, to see which the referrer keeps
FRAME_URL = f"https://{fault_server.FRAME_HOST}/nel-lab/frame?nel_ref=frame#nel-ref"

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Written beside the target and renamed over it, so an interrupt never leaves half a file
def write_json(path: Path, value) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


# A hostname as a safe, bounded directory name
def host_label(host: str | None) -> str:
    label = re.sub(r"[^a-z0-9.-]", "_", (host or "").lower()).strip("._-")[:60]
    return label or "host"


# Only the newest batch of a mode keeps its files
def discard_batch_files(root: Path, result: dict) -> None:
    for key in ("netlog_file", "queued_reports_file"):
        name = result.pop(key, None)
        if name:
            (root / name).unlink(missing_ok=True)


def probe_url(target: str, mode: str, marker: str) -> str:
    parts = urlsplit(target)
    query = parse_qsl(parts.query, keep_blank_values=True) + [("nel_trial", marker)]
    path = f"{parts.path.rstrip('/')}/{mode}"
    return urlunsplit((parts.scheme, parts.netloc, path,
                       urlencode(query), PROBE_FRAGMENT))


# Every collector the trial knows of, not just the probed policy's
def blocked_collectors(target_collectors: list[str], discovered: dict | None = None,
                       trial_collectors: list[str] | None = None) -> list[str]:
    hosts = list(target_collectors) + list(trial_collectors or [])
    if discovered is not None:
        hosts += list(discovered["collector_hosts"])
    return sorted(set(hosts))


# Every collector host from the store and from any raw Report-To header
def trial_collector_hosts(store: dict, by_host: dict) -> list[str]:
    hosts = set().union(*nel.endpoint_index(store).values())
    for headers in by_host.values():
        hosts.update(nel.header_collector_hosts(headers))
    return sorted(hosts)


# The --host-resolver-rules value. First match wins, so the pin goes first
def resolver_rules(hosts: list[str], pin: tuple[str, str] | None = None,
                   documents: list[str] | None = None) -> str:
    rules = [f"MAP {host} ~NOTFOUND" for host in hosts]
    for host in documents or []:
        rules.insert(0, f"MAP {host} 127.0.0.1:{fault_server.FAULT_PORT}")
    if pin:
        rules.insert(0, f"MAP {pin[0]} {pin[1]}")
    return ", ".join(rules)


# Hosts session 2 serves locally while probing a discovered policy
def document_hosts(state: dict, discovered: dict | None) -> list[str]:
    # Navigation-path rows load no document
    if discovered is None or discovered.get("path") == "navigation":
        return []
    hosts = [state["target_host"], urlsplit(state.get("landing_url") or "").hostname]
    if discovered.get("path") == "cross_site":
        hosts.append(fault_server.FRAME_HOST)
    # Never the probed host
    probed = discovered["origin_host"]
    return sorted({host for host in hosts if host and host != probed})


# The page session 2 loads before probing: on the site the policy was stored under, or None
def probe_page_url(state: dict, discovered: dict) -> str | None:
    final = state.get("landing_url")
    # Session 1's landing URL first, for its real referrer; never the probed host itself
    candidates = ([final] if nel.landing_host(discovered["origin_host"], final) else []) \
        + [state["target_url"]]
    site = discovered.get("nak_site_host")
    # An unreadable NAK keeps the first candidate rather than refusing
    if site is None:
        return candidates[0]
    # A fetch from any other site looks up a key the policy was never stored under
    return next((url for url in candidates
                 if nel.same_site_as_nak(urlsplit(url).hostname or "", site)), None)


# Where a probed row's session-2 artefacts go
def artefact_dir(root: Path, row: dict | None) -> Path:
    if row is None or (row.get("relation") == "redirect" and row.get("same_site")):
        return root
    return root / host_label(row["origin_host"])


# The filename segment saying which kind of policy a batch probed
def batch_tag(row: dict | None) -> str:
    if row is None:
        return ""
    if row.get("relation") == "redirect":
        return "redirect-"
    if row.get("relation") == "hop":
        return "hop-"
    site = f"site_{row['nak_site_host']}-" if row.get("site_segment") else ""
    return site + ("cross_site-" if row.get("path") == "cross_site" else "")


# A zero rate can never queue a report
def rate_permits_probing(rate) -> bool:
    return isinstance(rate, (int, float)) and rate > 0


def batch_size(rate) -> int:
    if not rate_permits_probing(rate):
        return 0
    return max(1, min(math.ceil(1 / rate), MAX_BATCH_PROBES))


def make_run_dir() -> Path:
    run_dir = TRIAL_ROOT / f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir

# A new folder for one target, suffixed -2, -3... if taken; mkdir is the claim
def claim_trial_dir(run_dir: Path, host: str | None) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    label, nth = host_label(host), 1
    while True:
        root = run_dir / (label if nth == 1 else f"{label}-{nth}")
        try:
            root.mkdir()
            return root
        except FileExistsError:
            nth += 1


# Create a trial directory inside the run directory
def make_trial(url: str, run_dir: Path, chromium: str) -> tuple[Path, dict]:
    chromium = Path(chromium).expanduser()
    if not chromium.is_file():
        raise SystemExit(f"Chromium executable not found: {chromium}")

    host = urlsplit(url).hostname
    # The profile is made later, only if Chromium launches
    root = claim_trial_dir(run_dir, host)

    state = {
        "target_url": url,
        "target_host": host,
        "chromium": str(chromium.resolve()),
        "outcome": "started",
    }
    return root, state


# Session 1's artefact: what the target served and what the profile stored
def write_policy_file(root: Path, state: dict, store: dict | None) -> None:
    write_json(root / "nel-policies.json", {
        "target_url": state["target_url"],
        "target_host": state["target_host"],
        "final_url": state.get("final_url"),
        # What the landing, document hosts and probe page are read off; differs from final_url only after the fallback
        "landing_url": state.get("landing_url"),
        "outcome": state["outcome"],
        "store_reliable": state.get("store_reliable"),
        "navigation_error": state.get("navigation_error"),
        "document_status": state.get("document_status"),
        # Every HTTP hop of the target's navigation, and where it ended up
        "redirect_chain": state.get("redirect_chain"),
        "landing": state.get("landing"),
        # Cross-site intermediate hops with a policy of their own
        "hops": state.get("hops") or [],
        # The cookie prompt session 1 found and clicked, if any
        "consent": state.get("consent"),
        "expires_at": state.get("expires_at"),
        "policy_header_unparseable": state.get("policy_header_unparseable"),
        "policy": state.get("policy"),
        "collector_hosts": state.get("collector_hosts", []),
        # Blackholed by every session-2 batch on top of the policy's own
        "trial_collectors": state.get("trial_collectors", []),
        "discovered": state.get("discovered", []),
        # Hosts whose headers were merged into this folder
        "site_hosts": state.get("site_hosts", []),
        "store": store,
    })


# Which folder a host's raw headers go in; a discovered policy or a hop keeps its own
def header_folder(root: Path, host: str, state: dict, sites: set[str]) -> Path:
    discovered = ({d["origin_host"] for d in state.get("discovered") or []}
                  | {h["host"] for h in state.get("hops") or []})
    if host == state["target_host"] or (nel.is_first_party(host, sites)
                                        and host not in discovered):
        return root
    landing = state.get("landing")
    if (landing and not landing["same_site"] and host not in discovered
            and (host == landing["host"]
                 or nel.same_site_as_nak(host, landing.get("site")))):
        return root / host_label(landing["host"])
    return root / host_label(host)


# Write raw reporting headers per folder, merging values that differ by token
def write_header_files(root: Path, state: dict, by_host: dict,
                       sites: set[str]) -> dict[Path, list[str]]:
    merged: dict[Path, dict[str, dict[str, dict]]] = {}
    hosts: dict[Path, set[str]] = {}
    for host, headers in by_host.items():
        folder = header_folder(root, host, state, sites)
        hosts.setdefault(folder, set()).add(host)
        for name, entries in headers.items():
            into = merged.setdefault(folder, {}).setdefault(name, {})
            for entry in entries:
                # Grouped by shape, but the stored value stays raw
                group = into.setdefault(nel.value_shape(entry["value"]),
                                        {"value": entry["value"], "raw": set(), "hosts": set()})
                group["raw"].add(entry["value"])
                group["hosts"].add(host)
    for folder, headers in merged.items():
        folder.mkdir(exist_ok=True)
        for name, groups in headers.items():
            write_json(folder / nel.HEADER_FILES[name],
                       [{"value": g["value"], "variants": len(g["raw"]),
                         "hosts": sorted(g["hosts"])} for g in groups.values()])
    return {folder: sorted(names) for folder, names in hosts.items()}


# Why a discovered policy is not probed, or None if it is
def not_probed_reason(discovered: dict, state: dict | None = None) -> str | None:
    if not discovered.get("collector_hosts"):
        return "no_known_collector"
    # A fetch reaches the policy only from a page on the site it was stored under
    if (state is not None and discovered.get("path") != "navigation"
            and probe_page_url(state, discovered) is None):
        return "no_document_on_nak_site"
    return None


# Why a subfolder exists: a cross-site redirect target, a redirect hop or an embedded host
def host_relation(host: str, landing: dict | None, hops: dict | None = None) -> str:
    if landing and not landing["same_site"] and host == landing["host"]:
        return "redirect"
    if hops and host in hops:
        return "hop"
    return "embedded"


# Write each subfolder's own nel-policies.json
def write_host_policy_files(root: Path, state: dict, by_host: dict,
                            store: dict, folder_hosts: dict[Path, list[str]]) -> None:
    stored = {row.get("origin_host"): row for row in store.get("rows") or []}
    discovered = {d["origin_host"]: d for d in state.get("discovered", [])}
    landing = state.get("landing")
    hops = {h["host"]: h for h in state.get("hops") or []}

    for folder, site_hosts in folder_hosts.items():
        if folder == root:
            continue
        # The folder's own host
        host = (landing["host"] if landing and folder == root / host_label(landing["host"])
                else next((h for h in hops if folder == root / host_label(h)), site_hosts[0]))
        headers = by_host.get(host) or {}
        nel_entries = headers.get("nel")
        report_to = headers.get("report-to")
        policy = nel.policy_from_headers(
            nel_entries[0]["value"] if nel_entries else None,
            report_to[0]["value"] if report_to else None,
            nel_entries[0]["responses"][0]["url"] if nel_entries else None)

        row = stored.get(host)
        nak = nel.nak_site_host(row.get("nik")) if row else None

        relation = host_relation(host, landing, hops)
        if policy is None:
            reason = "no_nel_header"
        elif relation == "redirect":
            reason = landing["not_probed_reason"]
        elif relation == "hop":
            reason = hops[host]["not_probed_reason"]
        elif host in discovered:
            reason = not_probed_reason(discovered[host], state)
        elif row is None:
            reason = "policy_not_in_store"
        else:
            reason = "same_registrable_domain_as_target"

        record = {
            "host": host,
            "relation": relation,
            "site_hosts": site_hosts,
            "target_url": state["target_url"],
            "policy": policy,
            "stored_in_profile": row is not None,
            "stored_under_nak_site": nak,
            "store_reliable": state.get("store_reliable"),
            "not_probed_reason": reason,
        }
        if relation == "redirect":
            record["note"] = "reached by the target's redirect, not loaded as a resource or frame"
            record["redirect_chain"] = state.get("redirect_chain")
        elif relation == "hop":
            record["note"] = "an intermediate hop of the target's redirect, not loaded as a resource or frame"
            record["redirect_chain"] = state.get("redirect_chain")
        write_json(folder / "nel-policies.json", record)


# A trial's error record, written only when something went wrong
ERROR_FILE = "error.json"

# Chromium's net error code inside a Playwright message
NET_ERROR_PATTERN = re.compile(r"net::(ERR_[A-Z0-9_]+)")

# The most severe category wins when several apply
ERROR_CATEGORIES = ("worker_crash", "trial_exception", "foreign_traffic", "dns",
                    "navigation", "http_status", "mode_error", "consent_guard", "close_wedge", "screenshot")


# A navigation error as one countable code
def net_error_code(message: str | None, error_type: str | None) -> str | None:
    if not message:
        return None
    match = NET_ERROR_PATTERN.search(message)
    if match:
        return match.group(1)
    return "PLAYWRIGHT_TIMEOUT" if error_type == "TimeoutError" else "PLAYWRIGHT_ERROR"


# The document's status when it is not 200, else None
def http_error_status(state: dict) -> int | None:
    status = state.get("document_status")
    return status if isinstance(status, int) and status != 200 else None


# Every error field of a trial, derived once so both records agree
def error_fields(state: dict) -> dict:
    present = {
        "trial_exception": bool(state.get("trial_exception")),
        "dns": bool(state.get("gai_error")),
        "navigation": bool(state.get("navigation_error")),
        "http_status": http_error_status(state) is not None,
        "mode_error": bool(state.get("errors")),
        # Session 2 sent a real request to a host it does not serve
        "foreign_traffic": bool(state.get("foreign_traffic")),
        # Session 1's page stopped answering the consent search and was killed
        "consent_guard": consent_guard(state) is not None,
        # A browser that would not close and had to be signalled
        "close_wedge": bool(state.get("close_wedges")),
        # Session 1 launched but left no policy-screenshot.png
        "screenshot": bool(state.get("screenshot_error")),
    }
    # worker_crash is only ever set by main.py, which sees the crash
    category = next((c for c in ERROR_CATEGORIES if present.get(c)), "none")
    return {"error_category": category,
            "gai_error": state.get("gai_error"),
            "net_error": net_error_code(state.get("navigation_error_full")
                                        or state.get("navigation_error"),
                                        state.get("navigation_error_type")),
            "http_status": http_error_status(state)}


# What the consent guard killed, or None when it never fired
def consent_guard(state: dict) -> dict | None:
    consent = state.get("consent") or {}
    # renderer_killed is a list, possibly empty, exactly when the guard fired
    if consent.get("renderer_killed") is None:
        return None
    return {key: consent.get(key) for key in ("renderer_killed", "browser_killed", "error")}


# Write error.json if anything went wrong; returns its name or None
def write_error_file(root: Path, state: dict, fields: dict | None = None) -> str | None:
    fields = fields or error_fields(state)
    if fields["error_category"] == "none":
        return None
    record = {"target_url": state.get("target_url"),
              "final_url": state.get("final_url"),
              "outcome": state.get("outcome"),
              "written_utc": utc_now(),
              **fields}
    if state.get("gai_error"):
        record["resolution"] = {"errno": state["gai_error"],
                                "message": state.get("gai_message")}
    if state.get("navigation_error"):
        record["navigation"] = {"url": state.get("target_url"),
                                "error_type": state.get("navigation_error_type"),
                                "message": state.get("navigation_error_full")}
    if fields["http_status"] is not None:
        record["document"] = {"status": fields["http_status"],
                              "url": state.get("document_url")}
    if state.get("trial_exception"):
        record["trial_exception"] = state["trial_exception"]
    if state.get("errors"):
        record["mode_errors"] = list(state["errors"])
    if state.get("close_wedges"):
        record["close_wedges"] = list(state["close_wedges"])
    if state.get("foreign_traffic"):
        record["foreign_traffic"] = list(state["foreign_traffic"])
    if state.get("screenshot_error"):
        record["screenshot_error"] = state["screenshot_error"]
    if consent_guard(state) is not None:
        record["consent_guard"] = consent_guard(state)
    write_json(root / ERROR_FILE, record)
    return ERROR_FILE


# Suffix an outcome when the profile also holds a cross-site policy
def policy_outcome(base: str, discovered: list) -> str:
    return f"{base}_third_party_found" if discovered else base


# Where session 1's page ended up: the tab's URL, else the main document's if the tab left for a non-https page
def landing_url(state: dict) -> str | None:
    final = state.get("final_url")
    if urlsplit(final or "").scheme == "https":
        return final
    # A failed navigation has no document_url, so a chrome-error page still yields no landing
    document = state.get("document_url")
    return document if urlsplit(document or "").scheme == "https" else final


# Where the target's navigation landed, if it left the target host
def landing_record(state: dict, store: dict, by_host: dict) -> dict | None:
    host = nel.landing_host(state["target_host"], state.get("landing_url"))
    if host is None:
        return None
    same_site = nel.redirect_is_same_site(state["target_host"], host, store)
    row = nel.landing_policy(store, host)
    if row is not None:
        row["same_site"] = same_site
        add_header_collectors(row, by_host)
    if row is None:
        reason = "no_stored_policy"
    elif any(d["origin_host"] == host for d in state.get("discovered") or []):
        reason = "already_probed_as_third_party"
    else:
        reason = not_probed_reason(row)
    return {"host": host, "same_site": same_site,
            "site": nel.landing_site(store, host),
            "policy": row, "not_probed_reason": reason}


# Intermediate redirect hops holding a policy of their own; only a different party is probed
def hop_records(state: dict, store: dict, by_host: dict) -> list[dict]:
    landing = state.get("landing")
    skip = {state["target_host"], landing["host"] if landing else None}
    hosts = []
    for hop in state.get("redirect_chain") or []:
        parts = urlsplit(hop.get("url") or "")
        if parts.scheme == "https" and parts.hostname and parts.hostname not in skip | set(hosts):
            hosts.append(parts.hostname)
    records = []
    for host in hosts:
        row = nel.landing_policy(store, host)
        # No own row, nothing to probe; redirect_chain already records the hop
        if row is None:
            continue
        row["relation"] = "hop"
        add_header_collectors(row, by_host)
        same_site = nel.same_site_as_nak(state["target_host"], row["nak_site_host"])
        if same_site:
            reason = "same_site_as_target"
        elif any(d["origin_host"] == host for d in state.get("discovered") or []):
            reason = "already_probed_as_third_party"
        else:
            reason = not_probed_reason(row)
        records.append({"host": host, "same_site": same_site, "policy": row,
                        "not_probed_reason": reason})
    return records


# The landing result for a trial whose session 2 never ran
def landing_not_run(landing: dict) -> dict:
    reason = landing["not_probed_reason"]
    return {"host": landing["host"], "same_site": landing["same_site"],
            "outcome": f"not_probed_{reason}" if reason else None, "modes": {}}


# Add the collectors a row's own Report-To headers named
def add_header_collectors(row: dict, by_host: dict) -> None:
    from_headers = nel.header_collector_hosts(by_host.get(row["origin_host"]))
    row["collector_hosts_store"] = list(row["collector_hosts"])
    row["collector_hosts_headers"] = from_headers
    row["collector_hosts"] = sorted(set(row["collector_hosts"]) | set(from_headers))


# Whether session 2 has a landing or hop policy to probe
def redirect_probeable(state: dict) -> bool:
    return any(r and r["policy"] and not r["not_probed_reason"]
               for r in [state.get("landing"), *(state.get("hops") or [])])


# Session 1: install the policy, record it and what the profile stored
def run_policy_session(pw, root: Path, state: dict) -> dict:
    with browser.watch_close_wedges() as wedges:
        navigation = browser.collect_headers(
            pw,
            browser.Launch(profile=root / "profile",
                           netlog=root / "netlog-policy.json",
                           executable=state["chromium"]),
            screenshot=root / "policy-screenshot.png",
            url=state["target_url"],
            settle_ms=SETTLE_MS)
    # A wedged close is recorded, never retried: a retry is a real request
    record_close_wedges(state, wedges, session="policy", host=state["target_host"])
    # The NetLog also holds responses Playwright never surfaced: late ones, and Reporting uploads
    responses = nel.merge_responses(navigation["responses"],
                                    nel.netlog_responses(root / "netlog-policy.json"))
    navigation_error = navigation["error"]
    state["final_url"] = navigation["final_url"]
    state["navigation_error"] = navigation_error
    # Extra navigation details for error.json and batch.json
    state["navigation_error_full"] = navigation["error_full"]
    state["navigation_error_type"] = navigation["error_type"]
    state["document_status"] = navigation["document_status"]
    state["document_url"] = navigation["document_url"]
    state["redirect_chain"] = navigation["redirect_chain"]
    state["landing_url"] = landing_url(state)
    state["screenshot_error"] = navigation["screenshot_error"]
    # Whether a cookie prompt was found and clicked; None when the navigation failed
    state["consent"] = navigation["consent"]

    chosen = nel.select_policy(responses, state["target_host"])
    store = nel.read_policy_store(root / "profile", root / "policy-store")
    state["discovered"] = nel.discovered_policies(store, state["target_host"])
    state["received_ip_address"] = nel.received_ip_address(store, state["target_host"])
    state["expires_at"] = nel.stored_expiry(store, state["target_host"])
    # An unreadable store (a hot journal) is no evidence of absence either
    state["store_reliable"] = (nel.netlog_finalized(root / "netlog-policy.json")
                               and not store.get("error"))

    # The store tells same-site hosts and redirects from third parties
    by_host = nel.headers_by_host(responses)
    # Blackholed by every session-2 batch
    state["trial_collectors"] = trial_collector_hosts(store, by_host)
    # Also blackhole collectors from raw headers, which the store can lose
    for row in state["discovered"]:
        add_header_collectors(row, by_host)
    # One host stored under two sites with the same bit: its files need the site to stay apart
    pairs = Counter((row["origin_host"], row.get("nak_is_cross_site")) for row in state["discovered"])
    for row in state["discovered"]:
        row["site_segment"] = pairs[(row["origin_host"], row.get("nak_is_cross_site"))] > 1
    state["landing"] = landing_record(state, store, by_host)
    landing = state["landing"]
    state["hops"] = hop_records(state, store, by_host)
    sites = nel.first_party_sites(
        store, state["target_host"],
        landing["host"] if landing and landing["same_site"] else None)
    folder_hosts = write_header_files(root, state, by_host, sites)
    state["site_hosts"] = folder_hosts.get(root, [])
    write_host_policy_files(root, state, by_host, store, folder_hosts)

    if not chosen:
        unparseable = nel.unparseable_nel_values(responses, state["target_host"])
        if unparseable:
            state["policy_header_unparseable"] = unparseable
            state["outcome"] = policy_outcome("policy_header_unparseable",
                                              state["discovered"])
        elif state["discovered"]:
            state["outcome"] = "no_policy_header_third_party_found"
        # A redirect chain that failed part way can still install a policy
        elif navigation_error:
            state["outcome"] = "target_unreachable"
        elif not state["store_reliable"]:
            state["outcome"] = "store_unreliable"
        else:
            state["outcome"] = "no_policy_header"
        write_policy_file(root, state, store)
        return state

    nel_objects = nel.parse_json_objects(chosen["nel"])
    groups = nel.parse_json_objects(chosen["report_to"])
    policy = nel_objects[0] if nel_objects else {}
    served = {"failure_fraction": policy.get("failure_fraction", nel.FAILURE_FRACTION_DEFAULT),
              "success_fraction": policy.get("success_fraction", nel.SUCCESS_FRACTION_DEFAULT)}
    # Chromium keeps an origin's last header, which need not be the one chosen above
    stored = nel.stored_rates(store, state["target_host"])
    state["policy"] = {
        "response_url": chosen["url"],
        "response_status": chosen["status"],
        "nel": policy,
        "report_to": groups,
        # The rates that gate and size every mode: the store's, else the served header's
        **(stored or served),
        "rates_from": "store" if stored else "header",
        "served_failure_fraction": served["failure_fraction"],
        "served_success_fraction": served["success_fraction"],
        "max_age": policy.get("max_age"),
        "include_subdomains": policy.get("include_subdomains", False),
    }
    # Collectors from the policy and every Report-To the target served
    state["collector_hosts"] = sorted(set(nel.collector_hosts(policy, groups))
                                      | set(nel.header_collector_hosts(
                                          by_host.get(state["target_host"]))))
    # A same-site landing host is probed only if the target has no policy
    if (landing and landing["same_site"] and not landing["not_probed_reason"]
            and state["collector_hosts"]):
        landing["not_probed_reason"] = "same_site_as_target"

    state["outcome"] = ("policy_recorded" if state["collector_hosts"]
                        else policy_outcome("policy_without_collector",
                                            state["discovered"]))
    write_policy_file(root, state, store)
    return state


# Record stuck closes, tagged with where they happened
def record_close_wedges(state: dict, wedges: list[dict], **where) -> None:
    for wedge in wedges:
        state.setdefault("close_wedges", []).append({**where, **wedge})


# Every probe URL of one batch
def batch_probe_urls(target_url: str, mode: str, batch: int, size: int) -> list[str]:
    return [probe_url(target_url, mode, f"{mode}-{batch}-{n}") for n in range(1, size + 1)]


def run_batch(pw, out: Path, spec: browser.Launch, state: dict, mode: str, batch: int,
              size: int, discovered: dict | None = None) -> dict:
    # The probe path is fixed by which NAK the row is stored under
    path = "navigation" if discovered is None else discovered["path"]
    tag = batch_tag(discovered)
    netlog = out / f"netlog-{tag}{mode}-{batch}.json"
    reports_file = out / f"queued-reports-{tag}{mode}-{batch}.json"
    # Only the NetLog is per batch: each batch needs its own finalized file
    spec = spec._replace(netlog=netlog)
    # Probed at its own exact origin
    origin = (state["target_url"] if discovered is None
              else f"https://{discovered['origin_host']}/")
    urls = batch_probe_urls(origin, mode, batch, size)
    # Fragment-stripped, so it compares to the report's URL
    probe_urls = nel.comparable_urls(urls)

    with browser.watch_close_wedges() as wedges:
        if path == "navigation":
            probes = browser.probe_batch(pw, spec, urls, settle_ms=SETTLE_MS)
        elif path == "cross_site":
            probes = browser.probe_batch_cross_site(
                pw, spec, page_url=probe_page_url(state, discovered), frame_url=FRAME_URL,
                urls=urls, settle_ms=SETTLE_MS, probe_timeout_ms=PROBE_TIMEOUT_MS)
        else:
            probes = browser.probe_batch_subresource(
                pw, spec, page_url=probe_page_url(state, discovered), urls=urls,
                settle_ms=SETTLE_MS, probe_timeout_ms=PROBE_TIMEOUT_MS)
    record_close_wedges(state, wedges, session="probe", host=urlsplit(origin).hostname,
                        mode=mode, batch=batch)

    # Probes that did what the mode expects (fail, or succeed for success)
    want_failure = mode in EXPECT_PROBE_FAILURE
    behaved = sum(1 for failed in probes if failed == want_failure)

    # Bookkeeping for the console and the early exit only
    result = {"probe_host": urlsplit(origin).hostname,
              "batch": batch,
              # The browser would not close and the watchdog signalled it
              "close_wedged": bool(wedges),
              "probes_sent": len(probes),
              "probes_behaved": behaved,
              # None until the NetLog is read: unreadable is not zero
              "reports_queued": None,
              "evidence_reports": None,
              "netlog_file": netlog.name,
              "queued_reports_file": reports_file.name}

    netlog_data = nel.load_netlog(netlog)
    if netlog_data is None:
        result["outcome"] = "netlog_unreadable"
        # Unreadable is not the same as none queued
        write_json(reports_file, None)
        return result

    blocks = nel.reporting_blocks(netlog_data)
    reports = nel.queued_reports(blocks)
    evidence = [r for r in reports if nel.is_evidence(r, probe_urls, mode in EXPECT_OK)]
    result["reporting_blocks"] = len(blocks)
    result["reports_queued"] = len(reports)
    result["evidence_reports"] = len(evidence)

    # Detects subresource probes that never reached the network stack
    if path != "navigation":
        result["probes_requested"] = len(nel.requested_urls(netlog_data, probe_urls))
    # Only the probed host and the hosts served locally may answer the page
    allowed = {result["probe_host"], *document_hosts(state, discovered)}
    foreign = nel.foreign_responses(netlog_data, allowed)
    result["foreign_hosts"] = len(foreign)
    if foreign:
        state.setdefault("foreign_traffic", []).append(
            {"host": result["probe_host"], "mode": mode, "batch": batch, "responses": foreign})
    mismatched = nel.address_mismatches(reports, probe_urls)
    result["address_mismatches"] = len(mismatched)
    # Real traffic overrides evidence: the page was not the stub this method assumes
    if foreign:
        result["outcome"] = "foreign_traffic"
    # A wrong pin overrides evidence: it did not measure this mode's fault
    elif mismatched:
        result["outcome"] = "address_mismatch"
    elif evidence:
        result["outcome"] = queued_outcome(mode)
    elif len(probes) < size:
        result["outcome"] = "probe_stalled"
    elif not result["reporting_blocks"]:
        result["outcome"] = "no_reporting_info_in_netlog"
    elif path != "navigation" and not result["probes_requested"]:
        result["outcome"] = "blocked_before_network"
    elif not result["probes_behaved"]:
        result["outcome"] = ("probe_did_not_fail" if mode in EXPECT_PROBE_FAILURE
                             else "probe_did_not_complete")
    else:
        result["outcome"] = "inconclusive_no_queued_report"

    write_json(reports_file, reports)
    return result


# Whether and how one mode runs
class Phase(NamedTuple):
    batch_probes: int
    probe_host: str
    collector_hosts: list[str]
    # The address the firewall modes pin to, None for dns_unresolved
    blocked_address: str | None
    # What the fault server answers, None for the modes that need no server
    redirect_status: int | None
    # Hosts session 2 serves locally instead of fetching
    document_hosts: list[str]
    # When this policy lapses, or None where the store carried no expiry
    expires_at: float | None
    # Why this mode is not running, or None when it is
    skipped: str | None


def plan_phase(mode: str, rates: dict, probe_host: str, collectors: list[str],
               received_ip: str | None, documents: list[str] | None = None,
               expires_at: float | None = None) -> Phase:
    rate = rates.get(rate_key(mode))
    firewalled = mode in FIREWALL_MODES
    if not rate_permits_probing(rate):
        skipped = "rate_zero"
    elif firewalled and not received_ip:
        skipped = "no_received_ip_address"
    # Checked before the first batch as well as between them
    elif policy_expired(expires_at):
        skipped = "policy_expired"
    else:
        skipped = None
    return Phase(batch_probes=batch_size(rate),
                 probe_host=probe_host,
                 collector_hosts=collectors,
                 blocked_address=received_ip if firewalled else None,
                 redirect_status=REDIRECT_STATUS.get(mode),
                 document_hosts=documents,
                 expires_at=expires_at,
                 skipped=skipped)


# Overrule a batch's outcome if the rule lapsed or the policy expired
def override_outcome(result: dict, mode: str, phase: Phase, lapsed: bool) -> None:
    if lapsed:
        result["outcome"] = "rule_lapsed"
    # An address mismatch or real traffic stays: both are the instrument's fault
    elif (policy_expired(phase.expires_at)
            and result["outcome"] not in (queued_outcome(mode), "address_mismatch",
                                          "foreign_traffic")):
        result["outcome"] = "policy_expired"


# One batch with its firewall rule held for just that batch
def run_guarded_batch(pw, out: Path, spec: browser.Launch, state: dict, mode: str,
                      batch: int, phase: Phase, discovered: dict | None,
                      blocked: str | None, redirect_status: int | None) -> dict:
    if blocked:
        # Held for this batch and no longer
        effect = firewall.Effect(blocked, redirect_status is not None)
    else:
        # Resolver-blackhole modes hold no rule
        effect = contextlib.nullcontext()
    with effect:
        result = run_batch(pw, out, spec, state, mode, batch,
                           phase.batch_probes, discovered)
    override_outcome(result, mode, phase, bool(blocked) and effect.lapsed)
    return result


# Every batch of a mode; fills `batches` in place so a raise keeps them
def run_mode(pw, root: Path, state: dict, mode: str, phase: Phase,
             discovered: dict | None = None, batches: list | None = None) -> list[dict]:
    # Artefacts go in the row's subfolder
    out = artefact_dir(root, discovered)
    out.mkdir(exist_ok=True)
    blocked = phase.blocked_address
    redirect_status = phase.redirect_status
    documents = phase.document_hosts
    # Local Network Access applies only when documents are served from loopback
    public_port = fault_server.FAULT_PORT if documents else None
    batches = [] if batches is None else batches
    previous = None
    unbehaved = 0
    # Created inside the try so the finally always cleans it up
    server = None
    try:
        # 404 is a placeholder for a document-only server
        if documents or (blocked and redirect_status):
            server = fault_server.FaultServer(redirect_status or 404, documents)
        if blocked:
            # Resolve to the policy's own address; the nft rule stops the probe
            rule = resolver_rules(phase.collector_hosts,
                                  (phase.probe_host, blocked), documents)
            firewall.ensure_table()
        else:
            rule = resolver_rules([phase.probe_host] + phase.collector_hosts,
                                  None, documents)
        # Everything but the NetLog, which run_batch fills in
        spec = browser.Launch(profile=root / "profile",
                              executable=state["chromium"], resolver_rule=rule,
                              spki_pin=server.spki if server else None,
                              public_port=public_port)
        for batch in range(1, MAX_FAULT_BATCHES + 1):
            result = run_guarded_batch(pw, out, spec, state, mode, batch, phase,
                                       discovered, blocked, redirect_status)
            # Retry once a batch lost to a stuck close; it is blackholed too
            if result["outcome"] in WEDGE_RETRY_OUTCOMES and result["close_wedged"]:
                result = run_guarded_batch(pw, out, spec, state, mode, batch, phase,
                                           discovered, blocked, redirect_status)
                result["retried"] = True
            batches.append(result)
            if previous:
                discard_batch_files(out, previous)
            previous = result
            if (result["outcome"] == queued_outcome(mode)
                    or result["outcome"] in MODE_ENDING_OUTCOMES):
                break
            # A batch where nothing behaved carries no expected report
            unbehaved = unbehaved + 1 if not result["probes_behaved"] else 0
            if unbehaved >= MAX_UNBEHAVED_BATCHES:
                break
            time.sleep(RETRY_DELAY_MS / 1000)
    finally:
        if blocked:
            firewall.teardown()
        if server:
            server.stop()
    return batches

# Outcome when no batch ran: the shared skip reason, else no_attempts_run
def no_batch_outcome(modes: dict) -> str:
    reasons = {record["outcome"] for record in modes.values()}
    return reasons.pop() if len(reasons) == 1 else "no_attempts_run"


# A policy's outcome: its best batch, or why no batch ran
def sequence_outcome(batches: list[dict], modes: dict) -> str:
    return select_result(batches)["outcome"] if batches else no_batch_outcome(modes)


# One mode's record for batch.json: its outcome and what it spent
def mode_record(outcome: str, phase: Phase | None, rate, batches: list[dict]) -> dict:
    deciding = select_result(batches) if batches else None

    # A count summed over batches, or None if no batch could read it
    def total(key: str):
        values = [b.get(key) for b in batches if b.get(key) is not None]
        return sum(values) if values else None

    return {"outcome": outcome,
            "rate": rate,
            "batch_size": phase.batch_probes if phase else None,
            "batches": len(batches),
            "probes_sent": total("probes_sent"),
            "probes_behaved": total("probes_behaved"),
            "reports_queued": total("reports_queued"),
            "evidence_reports": total("evidence_reports"),
            # A retried batch replaced a wedged one, so it counts as a wedge too
            "close_wedges": sum(1 for b in batches if b.get("close_wedged"))
                            + sum(1 for b in batches if b.get("retried")),
            "retries": sum(1 for b in batches if b.get("retried")),
            "evidence_batch": (deciding["batch"]
                               if deciding and deciding["outcome"] in QUEUED_OUTCOMES
                               else None)}


# The deciding batch: the best queued one, else the last
def select_result(batches: list[dict]) -> dict:
    queued = [b for b in batches if b["outcome"] in QUEUED_OUTCOMES]
    if not queued:
        return batches[-1]
    return min(queued, key=lambda b: QUEUED_OUTCOMES.index(b["outcome"]))


# Session 2 for one policy: each probe mode in turn
def run_sequence(pw, root: Path, state: dict, probe: str,
                 discovered: dict | None = None) -> tuple[dict, list[dict]]:
    own = discovered is None
    # The target's own policy, or a discovered row
    rates = state["policy"] if own else discovered
    probe_host = state["target_host"] if own else discovered["origin_host"]
    stored = state if own else discovered
    received_ip = stored.get("received_ip_address")
    expires_at = stored.get("expires_at")
    # Every collector the trial knows of
    collectors = blocked_collectors(state.get("collector_hosts", []), discovered,
                                    state.get("trial_collectors"))
    # Same for every mode of this policy
    documents = document_hosts(state, discovered)

    outcomes, batches = {}, []
    for mode in PROBE_SEQUENCES[probe]:
        phase = plan_phase(mode, rates, probe_host, collectors, received_ip, documents,
                           expires_at)
        rate = rates.get(rate_key(mode))
        # One leak ends session 2: every later batch would load the same page again
        if state.get("foreign_traffic"):
            outcomes[mode] = mode_record("not_run_after_foreign_traffic", phase, rate, [])
            continue
        if phase.skipped:
            outcomes[mode] = mode_record(f"not_run_{phase.skipped}", phase, rate, [])
            continue
        # A raising mode must not discard earlier modes or its own batches
        mode_batches: list[dict] = []
        try:
            run_mode(pw, root, state, mode, phase, discovered, mode_batches)
        except Exception as error:
            outcomes[mode] = mode_record("failed", phase, rate, mode_batches)
            state.setdefault("errors", []).append(
                f"{probe_host} {mode}: {type(error).__name__}: {error}"[:ERROR_CHARS])
            continue
        outcomes[mode] = mode_record(select_result(mode_batches)["outcome"],
                                     phase, rate, mode_batches)
        batches.extend(mode_batches)
    return outcomes, batches


def run_probe_sessions(pw, root: Path, state: dict, probe: str) -> dict:
    batches = []

    # The target's own policy, if its collectors can be blackholed
    state["mode_results"] = {}
    if state.get("policy") and state.get("collector_hosts"):
        state["mode_results"], batches = run_sequence(pw, root, state, probe)

    # Then the redirect's landing host, at its own exact origin
    landing = state.get("landing")
    if landing:
        result = landing_not_run(landing)
        state["landing_result"] = result
        if not landing["not_probed_reason"]:
            result["modes"], landing_batches = run_sequence(pw, root, state, probe,
                                                            landing["policy"])
            batches.extend(landing_batches)
            result["outcome"] = sequence_outcome(landing_batches, result["modes"])

    # Then every cross-site intermediate hop, likewise at its own exact origin
    hop_results = []
    state["hop_results"] = hop_results
    for hop in state.get("hops") or []:
        result = landing_not_run(hop)
        hop_results.append(result)
        if not hop["not_probed_reason"]:
            result["modes"], hop_batches = run_sequence(pw, root, state, probe, hop["policy"])
            batches.extend(hop_batches)
            result["outcome"] = sequence_outcome(hop_batches, result["modes"])

    # Then the cross-site policies installed via the target
    discovered_results = []
    state["discovered_results"] = discovered_results
    for discovered in state.get("discovered", []):
        host = discovered["origin_host"]
        # Recorded either way; a refused one says why
        refused = not_probed_reason(discovered, state)
        if refused:
            discovered_results.append({"host": host,
                                       "nak_is_cross_site": discovered.get("nak_is_cross_site"),
                                       "nak_site_host": discovered.get("nak_site_host"),
                                       "outcome": f"not_probed_{refused}",
                                       "modes": {}})
            continue
        host_modes, host_batches = run_sequence(pw, root, state, probe, discovered)
        batches.extend(host_batches)
        discovered_results.append({
            "host": host,
            # Keeps a host stored under both NAKs apart
            "nak_is_cross_site": discovered.get("nak_is_cross_site"),
            # And one host stored under two sites with the same bit
            "nak_site_host": discovered.get("nak_site_host"),
            "outcome": sequence_outcome(host_batches, host_modes),
            "modes": host_modes})

    # Only the target's own batches may set the trial's outcome
    own = [b for b in batches if b["probe_host"] == state["target_host"]]
    if own:
        state["outcome"] = select_result(own)["outcome"]
    return state


# Drop session 1's HTTP cache and service workers; the NEL store stays
def clear_profile_caches(profile: Path) -> None:
    for name in PROFILE_CACHES:
        shutil.rmtree(profile / "Default" / name, ignore_errors=True)


# Both sessions; a failure propagates to main.py
def run_trial(root: Path, state: dict, probe: str, policy_only: bool) -> dict:
    # One Playwright driver per trial; Chromium relaunches per batch
    (root / "profile").mkdir(exist_ok=True)
    try:
        with browser.driver() as pw:
            state = run_policy_session(pw, root, state)
            # Stop after session 1 unless there is something to probe
            if policy_only or (state["outcome"] not in PROBEABLE_OUTCOMES
                               and not redirect_probeable(state)):
                if not policy_only:
                    if state.get("landing"):
                        state["landing_result"] = landing_not_run(state["landing"])
                    state["hop_results"] = [landing_not_run(h) for h in state.get("hops") or []]
                return state
            clear_profile_caches(root / "profile")
            return run_probe_sessions(pw, root, state, probe)
    finally:
        # Every browser is closed; policy-store/ keeps the profile's only evidence
        shutil.rmtree(root / "profile", ignore_errors=True)
        # Every NetLog has been read; store them as .json.zst
        nel.compress_netlogs(root)
