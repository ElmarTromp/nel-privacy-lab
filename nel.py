"""Reading NEL state: response headers, the profile's store, and the NetLog.
Raw reporting headers are kept verbatim for later research.
"""

import base64
import json
import os
import re
import shutil
import sqlite3
from collections import Counter
from compression import zstd
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

# Relative to the profile directory
STORE_PATH = Path("Default") / "Reporting and NEL"

# NEL's own defaults
FAILURE_FRACTION_DEFAULT = 1.0
SUCCESS_FRACTION_DEFAULT = 0.0

# The reporting headers and the files they are saved to
HEADER_FILES = {"nel": "nel.json",
                "report-to": "report-to.json",
                "reporting-endpoints": "reporting-endpoints.json"}


# NEL and Report-To carry one or more JSON objects
def parse_json_objects(text: str | None) -> list[dict]:
    if not text:
        return []
    # A header value holds no raw newline, so one only marks two headers Playwright joined
    text = text.replace("\n", ", ")
    try:
        parsed = json.loads(f"[{text}]")
    except json.JSONDecodeError:
        return []
    return [obj for obj in parsed if isinstance(obj, dict)]


# Reporting headers seen: host -> header -> one entry per distinct raw value
def headers_by_host(responses: list[dict]) -> dict[str, dict[str, list[dict]]]:
    found: dict[str, dict[str, list[dict]]] = {}
    for response in responses:
        host = urlsplit(response["url"]).hostname
        if not host:
            continue
        for name in HEADER_FILES:
            value = response["headers"].get(name)
            if not value:
                continue
            entries = found.setdefault(host, {}).setdefault(name, [])
            where = {"url": response["url"], "status": response["status"]}
            # One entry per distinct value; the response just joins that entry's list.
            entry = next((e for e in entries if e["value"] == value), None)
            if entry:
                entry["responses"].append(where)
            else:
                entries.append({"value": value, "responses": [where]})
    return found


# The target's own policy; its NEL value must parse
def select_policy(responses: list[dict], target_host: str) -> dict | None:
    for response in responses:
        headers = response["headers"]
        if (headers.get("nel") and headers.get("report-to")
                and parse_json_objects(headers["nel"])
                and response["status"] < 400
                and urlsplit(response["url"]).hostname == target_host):
            return {"url": response["url"], "status": response["status"],
                    "nel": headers["nel"], "report_to": headers["report-to"]}
    return None


# The raw NEL values the target itself served that parse_json_objects refused
def unparseable_nel_values(responses: list[dict], target_host: str) -> list[str]:
    found = []
    for response in responses:
        value = response["headers"].get("nel")
        if (value and not parse_json_objects(value)
                and urlsplit(response["url"]).hostname == target_host
                and value not in found):
            found.append(value)
    return found


# One host's policy, built from the raw headers
def policy_from_headers(nel_value: str | None, report_to_value: str | None,
                        url: str | None = None) -> dict | None:
    objects = parse_json_objects(nel_value)
    if not objects:
        return None
    policy = objects[0]
    groups = parse_json_objects(report_to_value)
    return {
        "response_url": url,
        "nel": policy,
        "report_to": groups,
        "failure_fraction": policy.get("failure_fraction", FAILURE_FRACTION_DEFAULT),
        "success_fraction": policy.get("success_fraction", SUCCESS_FRACTION_DEFAULT),
        "max_age": policy.get("max_age"),
        "include_subdomains": policy.get("include_subdomains", False),
        "collector_hosts": collector_hosts(policy, groups),
    }


# Collectors from every Report-To served; the store keeps only the last one
def header_collector_hosts(headers: dict | None) -> list[str]:
    groups = [group for entry in (headers or {}).get("report-to") or []
              for group in parse_json_objects(entry["value"])]
    # An empty policy names no group, so every group's endpoints count
    return collector_hosts({}, groups)


# A URL's query string in a raw header value, JSON-escaped slashes included
URL_QUERY = re.compile(r'(https?:(?:\\?/){2}[^"\s?,]*)\?[^"\s,]*')


# Mask URL query strings so values differing only in a token group together
def value_shape(value: str) -> str:
    return URL_QUERY.sub(r"\1?…", value)


# Endpoint hosts of the Report-To group
def collector_hosts(nel_policy: dict, report_to_groups: list[dict]) -> list[str]:
    wanted = nel_policy.get("report_to")
    hosts = set()
    for group in report_to_groups:
        if wanted and group.get("group") != wanted:
            continue
        for endpoint in group.get("endpoints") or []:
            if isinstance(endpoint, dict) and isinstance(endpoint.get("url"), str):
                host = urlsplit(endpoint["url"]).hostname
                if host:
                    hosts.add(host)
    return sorted(hosts)


# Copy the store aside and read its NEL policies
def read_policy_store(profile: Path, destination: Path) -> dict:
    source = profile / STORE_PATH
    if not source.is_file():
        return {"located_at": None, "row_count": 0, "rows": []}
    result: dict = {"located_at": str(STORE_PATH), "row_count": 0, "rows": []}

    destination.mkdir(parents=True, exist_ok=True)
    for path in source.parent.glob(source.name + "*"):
        shutil.copy2(path, destination / path.name)

    connection = sqlite3.connect(f"file:{destination / source.name}?mode=ro", uri=True)
    try:
        connection.row_factory = sqlite3.Row
        rows = connection.execute("SELECT * FROM nel_policies").fetchall()
        endpoints = connection.execute("SELECT * FROM reporting_endpoints").fetchall()
    except sqlite3.Error as error:
        result["error"] = str(error)
        return result
    finally:
        connection.close()

    result["rows"] = [dict(row) for row in rows]
    result["row_count"] = len(rows)
    result["endpoints"] = [dict(row) for row in endpoints]
    return result


# A NAK's site host; Chromium applied the PSL, so it is the registrable domain
def nak_site_host(nik: str | None) -> str | None:
    try:
        serialized = json.loads(nik or "")[0]
        site = base64.b64decode(serialized)[8:].rstrip(b"\x00").decode()
    except Exception:
        return None
    return urlsplit(site).hostname

# Element [1] of the same NAK is the cross-site bit
def nak_is_cross_site(nik: str | None) -> bool | None:
    try:
        return bool(json.loads(nik or "")[1])
    except Exception:
        return None


# Same-site with the NAK when the origin is that host or a subdomain of it
def same_site_as_nak(origin_host: str, nak_host: str | None) -> bool:
    if not nak_host:
        return False
    return origin_host == nak_host or origin_host.endswith("." + nak_host)


# First-party sites: the target, a same-site landing, NAK sites above it
def first_party_sites(store: dict | None, target_host: str,
                      same_site_landing: str | None = None) -> set[str]:
    sites = {target_host, same_site_landing}
    for row in (store or {}).get("rows") or []:
        site = nak_site_host(row.get("nik"))
        if site and same_site_as_nak(target_host, site):
            sites.add(site)
    return {site for site in sites if site}


# The https host session 1 landed on, if it differs from the target
def landing_host(target_host: str, final_url: str | None) -> str | None:
    parts = urlsplit(final_url or "")
    if parts.scheme != "https" or not parts.hostname or parts.hostname == target_host:
        return None
    return parts.hostname


# The landing page's registrable domain: its own row's NAK, else the commonest
def landing_site(store: dict | None, host: str) -> str | None:
    rows = (store or {}).get("rows") or []
    own = own_row(store, host)
    if own:
        return nak_site_host(own.get("nik"))
    sites = Counter(nak_site_host(row.get("nik")) for row in rows)
    sites.pop(None, None)
    return sites.most_common(1)[0][0] if sites else None


# Whether a redirect stayed on the target's registrable domain
def redirect_is_same_site(target_host: str, host: str, store: dict | None) -> bool:
    site = landing_site(store, host)
    if site:
        return same_site_as_nak(target_host, site)
    return same_site_as_nak(host, target_host) or same_site_as_nak(target_host, host)


# The landing host's policy as a probeable row, probed by navigation
def landing_policy(store: dict | None, host: str) -> dict | None:
    row = own_row(store, host)
    if row is None:
        return None
    record = policy_row(row, endpoint_index(store))
    record["path"] = "navigation"
    record["relation"] = "redirect"
    return record


# Whether a host belongs to the first party rather than being a real third party
def is_first_party(host: str, sites: set[str]) -> bool:
    return any(same_site_as_nak(host, site) for site in sites)


# Third-party policies: stored rows whose origin is not same-site with their NAK
def discovered_policies(store: dict, target_host: str) -> list[dict]:
    by_key = endpoint_index(store)
    found = []
    for row in store.get("rows") or []:
        origin = row.get("origin_host")
        nak_host = nak_site_host(row.get("nik"))
        if not origin or origin == target_host or same_site_as_nak(origin, nak_host):
            continue
        record = policy_row(row, by_key)
        # The probe path is fixed by the row's NAK, never chosen
        record["path"] = "cross_site" if record["nak_is_cross_site"] else "subresource"
        record["relation"] = "embedded"
        found.append(record)
    return found


# Collector hosts keyed by (nik, origin_host, group_name), the store's join key
def endpoint_index(store: dict | None) -> dict[tuple, set[str]]:
    by_key: dict[tuple, set[str]] = {}
    for endpoint in (store or {}).get("endpoints") or []:
        host = urlsplit(endpoint.get("url") or "").hostname
        if host:
            key = (endpoint.get("nik"), endpoint.get("origin_host"),
                   endpoint.get("group_name"))
            by_key.setdefault(key, set()).add(host)
    return by_key


# One stored policy row as the probeable record session 2 runs on
def policy_row(row: dict, by_key: dict[tuple, set[str]]) -> dict:
    origin = row.get("origin_host")
    return {
        "origin_host": origin,
        "nak_site_host": nak_site_host(row.get("nik")),
        "nak_is_cross_site": nak_is_cross_site(row.get("nik")),
        "group_name": row.get("group_name"),
        "failure_fraction": row.get("failure_fraction"),
        "success_fraction": row.get("success_fraction"),
        "include_subdomains": bool(row.get("is_include_subdomains")),
        "received_ip_address": row.get("received_ip_address"),
        "expires_us_since_epoch": row.get("expires_us_since_epoch"),
        "expires_at": expiry_unix_seconds(row.get("expires_us_since_epoch")),
        "collector_hosts": sorted(
            by_key.get((row.get("nik"), origin, row.get("group_name")), set())),
    }


# Chromium stores times as microseconds since 1601-01-01, the Windows epoch
WINDOWS_EPOCH_OFFSET_S = 11_644_473_600


# A stored expiry as Unix seconds, or None if the row has none
def expiry_unix_seconds(expires_us) -> float | None:
    if expires_us is None:
        return None
    return expires_us / 1e6 - WINDOWS_EPOCH_OFFSET_S


# The origin's row under its own site's top-level key, not another key's
def own_row(store: dict | None, origin_host: str) -> dict | None:
    for row in (store or {}).get("rows") or []:
        nik = row.get("nik")
        if (row.get("origin_host") == origin_host
                and nak_is_cross_site(nik) is False
                and same_site_as_nak(origin_host, nak_site_host(nik))):
            return row
    return None


# The address an origin's own stored policy was received on
def received_ip_address(store: dict, origin_host: str) -> str | None:
    return (own_row(store, origin_host) or {}).get("received_ip_address") or None


# When an origin's own stored policy will lapse
def stored_expiry(store: dict, origin_host: str) -> float | None:
    row = own_row(store, origin_host) or {}
    return expiry_unix_seconds(row.get("expires_us_since_epoch"))


# The sampling rates Chromium stored for an origin's own policy, or None
def stored_rates(store: dict, origin_host: str) -> dict | None:
    row = own_row(store, origin_host)
    if row is None:
        return None
    rates = {key: row.get(key) for key in ("failure_fraction", "success_fraction")}
    # A missing column must not read as a rate
    return rates if all(isinstance(v, (int, float)) for v in rates.values()) else None


# A finished trial's NetLogs are stored compressed under this suffix
NETLOG_SUFFIX = ".zst"

# Level 3 with a content checksum: ~26x on a NetLog at a few hundred MB/s
NETLOG_ZSTD_OPTIONS = {zstd.CompressionParameter.compression_level: 3,
                       zstd.CompressionParameter.checksum_flag: 1}


# A NetLog as a text line stream, plain or zstd-compressed
def open_netlog(path: Path):
    if path.name.endswith(NETLOG_SUFFIX):
        return zstd.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open(encoding="utf-8", errors="replace")


# Compress every plain NetLog under root in place; a failure keeps the original
def compress_netlogs(root: Path) -> None:
    for source in sorted(root.rglob("netlog*.json")):
        target = source.with_name(source.name + NETLOG_SUFFIX)
        partial = source.with_name(target.name + ".tmp")
        try:
            with source.open("rb") as plain, zstd.open(
                    partial, "wb", options=NETLOG_ZSTD_OPTIONS) as packed:
                shutil.copyfileobj(plain, packed, 1 << 20)
            os.replace(partial, target)
            source.unlink()
        except (OSError, zstd.ZstdError):
            partial.unlink(missing_ok=True)


# An event line's own type is its last key; the source's type comes earlier
EVENT_TYPE_TAIL = re.compile(r'"type":(\d+)\},?\s*$')

# Chromium's initiator for its own requests, as opposed to a page's
BROWSER_INITIATOR = "not an origin"


# The ids of the two request events, from the NetLog's constants line
def request_event_ids(line: str) -> tuple[int | None, int | None]:
    try:
        types = json.loads(line[len('{"constants":'):].strip().rstrip(","))["logEventTypes"]
    except (ValueError, KeyError):
        return None, None
    return (types.get("URL_REQUEST_START_JOB"),
            types.get("HTTP_TRANSACTION_READ_RESPONSE_HEADERS"))


# A page's request: an origin asked for it, or it is a top-level navigation
def is_page_request(params: dict) -> bool:
    return (params.get("initiator") != BROWSER_INITIATOR
            or params.get("request_type") == "main frame")


# Read line by line: keep polledData, requested probe URLs and which hosts answered
# a page over the network; None if not finalized
def load_netlog(path: Path) -> dict | None:
    polled, requested, closed = None, set(), False
    start_job = read_headers = None
    # Source id -> host of every page request; Chromium's own requests are left out
    page_requests: dict[int, str] = {}
    responded = Counter()
    try:
        with open_netlog(path) as handle:
            for line in handle:
                if start_job is None and line.startswith('{"constants"'):
                    start_job, read_headers = request_event_ids(line)
                    continue
                # Only the line's tail is searched; most lines are skipped here
                match = EVENT_TYPE_TAIL.search(line[-48:])
                event = int(match.group(1)) if match else None
                if event is not None and event in (start_job, read_headers):
                    try:
                        parsed = json.loads(line.strip().rstrip(",] "))
                    except ValueError:
                        continue
                    params = parsed.get("params") or {}
                    source = (parsed.get("source") or {}).get("id")
                    # A redirect logs a second START_JOB carrying the new URL
                    if event == start_job and params.get("url"):
                        if is_page_request(params):
                            page_requests[source] = urlsplit(params["url"]).hostname
                        else:
                            page_requests.pop(source, None)
                    # Response headers are logged only for a network response, never a cache hit
                    elif event == read_headers and source in page_requests:
                        responded[page_requests[source]] += 1
                if "nel_trial=" not in line and "polledData" not in line and line[:1] != "}":
                    continue
                text = line.strip()
                if text.startswith('"polledData"'):
                    try:
                        polled = json.loads(text.split(":", 1)[1].strip().rstrip(","))
                    except ValueError:
                        return None
                elif text == "}" and polled is not None:
                    closed = True
                elif text.startswith("{") and "nel_trial=" in text:
                    # Event lines end with "," or "],"; the event itself ends with "}"
                    try:
                        url = (json.loads(text.rstrip(",] ")).get("params") or {}).get("url")
                    except ValueError:
                        continue
                    if url:
                        requested.add(strip_fragment(url))
    except (OSError, zstd.ZstdError, EOFError):
        return None
    if not closed:
        return None
    return {"polledData": polled, "requested": requested, "responded": dict(responded)}


# Every page response's headers as {url, status, headers}, Playwright's shape; works on a truncated NetLog
def netlog_responses(path: Path) -> list[dict]:
    start_job = read_headers = None
    # Source id -> current URL of each page request; a redirect's second START_JOB re-points it
    page_requests: dict[int, str] = {}
    responses = []
    try:
        with open_netlog(path) as handle:
            for line in handle:
                if start_job is None and line.startswith('{"constants"'):
                    start_job, read_headers = request_event_ids(line)
                    continue
                match = EVENT_TYPE_TAIL.search(line[-48:])
                event = int(match.group(1)) if match else None
                if event is None or event not in (start_job, read_headers):
                    continue
                try:
                    parsed = json.loads(line.strip().rstrip(",] "))
                except ValueError:
                    continue
                params = parsed.get("params") or {}
                source = (parsed.get("source") or {}).get("id")
                if event == start_job and params.get("url"):
                    if is_page_request(params):
                        page_requests[source] = params["url"]
                    else:
                        page_requests.pop(source, None)
                elif event == read_headers and source in page_requests:
                    lines = params.get("headers") or []
                    status = re.match(r"HTTP/\S+ (\d+)", lines[0]) if lines else None
                    headers: dict[str, str] = {}
                    for raw in lines[1:]:
                        name, sep, value = raw.partition(":")
                        if sep:
                            # Repeated headers joined with ", ", as Chromium combines them; parse_json_objects reads that
                            key = name.strip().lower()
                            headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()
                    responses.append({"url": page_requests[source],
                                      "status": int(status.group(1)) if status else 0,
                                      "headers": headers})
    except (OSError, zstd.ZstdError, EOFError):
        return responses
    return responses


# Playwright's responses plus the NetLog responses it never surfaced, matched on URL and status
def merge_responses(primary: list[dict], extra: list[dict]) -> list[dict]:
    # Playwright joins a repeated header inconsistently, so its values are kept and only unseen responses added
    unseen = Counter((response["url"], response["status"]) for response in primary)
    merged = list(primary)
    for response in extra:
        key = (response["url"], response["status"])
        if unseen[key]:
            unseen[key] -= 1
        else:
            merged.append(response)
    return merged


# Whether Chromium finished writing it, so polledData is complete
def netlog_finalized(path: Path) -> bool:
    return load_netlog(path) is not None


# Every polled reportingInfo block
def reporting_blocks(netlog: dict) -> list[dict]:
    return [entry["reportingInfo"] for entry in netlog.get("polledData") or []
            if "reportingInfo" in entry]



# A report's `url` may or may not keep the probe URL's fragment
def strip_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


# The batch's probe URLs with fragments stripped, for comparison
def comparable_urls(urls: list[str]) -> set[str]:
    return {strip_fragment(url) for url in urls}


# Which of these URLs the network stack actually issued a request for
def requested_urls(netlog: dict, probe_urls: set[str]) -> set[str]:
    return netlog.get("requested", set()) & probe_urls


# Hosts outside `allowed` that answered a page request over the network, with counts
def foreign_responses(netlog: dict, allowed: set[str]) -> dict[str, int]:
    return {host: count for host, count in sorted((netlog.get("responded") or {}).items())
            if host not in allowed}


# Queued reports from every block, exactly as Chromium wrote them
def queued_reports(blocks: list[dict]) -> list[dict]:
    records = []
    for block in blocks:
        records.extend(block.get("reports") or [])
    return records


# Type Chromium uses when a failure's address differs from the policy's
ADDRESS_CHANGED = "dns.address_changed"


# Whether a report is evidence for this batch: NEL type and exact probe URL
def is_evidence(report: dict, probe_urls: set[str], expect_ok: bool = False) -> bool:
    if report.get("type") != "network-error" or strip_fragment(report.get("url") or "") not in probe_urls:
        return False
    body = report.get("body")
    body_type = body.get("type") if isinstance(body, dict) else None
    # address_changed means another address was hit, not the fault this mode induced
    if body_type == ADDRESS_CHANGED:
        return False
    return body_type == "ok" if expect_ok else body_type != "ok"


# Probe-URL reports rewritten to dns.address_changed: a pin to the wrong address
def address_mismatches(reports: list[dict], probe_urls: set[str]) -> list[dict]:
    return [r for r in reports
            if strip_fragment(r.get("url") or "") in probe_urls
            and isinstance(r.get("body"), dict)
            and r["body"].get("type") == ADDRESS_CHANGED]
