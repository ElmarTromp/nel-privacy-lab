"""Shared setup for the analysis notebooks: paths, run selection, CSV I/O and small helpers."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ANALYSIS = Path(__file__).resolve().parent
REPO = ANALYSIS.parent
TRIALS = REPO / "nel_trials"
CSV_ROOT = ANALYSIS / "csv"

# The driver's own parsing is reused rather than re-implemented
sys.path.insert(0, str(REPO))
import importlib  # noqa: E402
import fault_server  # noqa: E402
import nel  # noqa: E402
import trial  # noqa: E402

# A running kernel keeps its first import of the driver too; reload so a driver change (e.g. FRAME_URL) applies
for module in (fault_server, nel, trial):
    importlib.reload(module)

QUEUED = set(trial.QUEUED_OUTCOMES)
MODES = trial.MODES
# Each fault as a figure or table reads it
MODE_LABELS = {"dns_unresolved": "DNS failure", "tcp_reset": "TCP refused", "http_error": "HTTP 404",
               "success": "HTTP 200"}

pd.set_option("display.max_rows", 60)
pd.set_option("display.max_colwidth", 80)

# One palette for every notebook: a single series is blue; first vs third party is blue vs orange; aqua is slot 3
COLORS = {"series": "#2a78d6", "first": "#2a78d6", "third": "#eb6834", "aqua": "#1baf7a", "muted": "#8a8984",
          "text": "#0b0b0b", "text_secondary": "#52514e", "grid": "#e4e3df"}
plt.rcParams.update({
    "figure.dpi": 110, "font.size": 10, "axes.labelcolor": COLORS["text_secondary"],
    "axes.edgecolor": COLORS["muted"], "axes.spines.top": False, "axes.spines.right": False,
    "xtick.color": COLORS["text_secondary"], "ytick.color": COLORS["text_secondary"],
    "axes.grid": True, "grid.color": COLORS["grid"], "grid.linewidth": 0.8, "axes.axisbelow": True,
    "legend.frameon": False,
})

# Lifetime buckets for max_age, right-inclusive, so 7 days exactly is "<= 7 days"
AGE_BUCKETS = [(86_400, "≤ 1 day"), (604_800, "≤ 7 days"), (2_592_000, "≤ 30 days"),
               (31_536_000, "≤ 1 year"), (float("inf"), "> 1 year")]


# The run to use: the one named, else the newest with a batch.json
def pick_run(run: str | None = None) -> str:
    if run:
        return run
    runs = sorted(p.name for p in TRIALS.iterdir() if (p / "batch.json").exists())
    if not runs:
        raise SystemExit(f"no run with a batch.json under {TRIALS}")
    return runs[-1]


def run_dir(run: str) -> Path:
    return TRIALS / run


def csv_dir(run: str) -> Path:
    return CSV_ROOT / run


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def unix_to_utc(seconds):
    return None if seconds is None else datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def host_of(url):
    return urlsplit(url or "").hostname


def joined(values):
    return ";".join(sorted(str(v) for v in values)) if values else None


# The site is appended only for a host stored under two sites with the same NAK bit
def policy_id(trial_id, role, host, cross_site, site=None):
    base = f"{trial_id}|{role}|{host}|{'cross_site' if cross_site else 'same_site'}"
    return f"{base}|{site}" if site else base


def save(df, run, name):
    path = csv_dir(run)
    path.mkdir(parents=True, exist_ok=True)
    df.to_csv(path / f"{name}.csv", index=False)
    return df


def load(run, name):
    path = csv_dir(run) / f"{name}.csv"
    if not path.exists():
        raise SystemExit(f"{path} is missing: run 00_export for {run} first")
    return pd.read_csv(path, low_memory=False)


# The NEL policy fields the spec defines: field -> (required, default)
NEL_SPEC = {"report_to": (True, None), "max_age": (True, None), "include_subdomains": (False, False),
            "success_fraction": (False, nel.SUCCESS_FRACTION_DEFAULT),
            "failure_fraction": (False, nel.FAILURE_FRACTION_DEFAULT),
            "request_headers": (False, []), "response_headers": (False, [])}

# Report body fields per phase, W3C NEL draft section 5.2: every report gets the first four (step 6), every phase but
# dns adds server_ip and protocol (step 7), and only application adds referrer, method and status_code (step 8)
BODY_FIELDS = ["sampling_fraction", "elapsed_time", "phase", "type", "server_ip", "protocol",
               "referrer", "method", "status_code"]
# The reports.csv column a body field is flattened into
BODY_COLUMN = lambda field: f"body_{field}" + ("_address" if field == "server_ip" else "")
BODY_SPEC = {"dns": set(BODY_FIELDS[:4]), "connection": set(BODY_FIELDS[:6]), "application": set(BODY_FIELDS)}

# One evidence report per policy x fault: the first its batch queued; later ones from the same batch are dropped
def first_evidence(reports):
    ev = reports[(reports["unreadable"] == False) & (reports["is_evidence"] == True)]
    first = ev[ev["evidence_rank_in_batch"] == 1]
    assert not first.duplicated(["policy_id", "mode"]).any(), "more than one first report per policy x fault"
    return first

# Targets that served a page: every outcome but the two that never did
def is_reachable(targets):
    return ~targets["outcome"].isin(trial.TARGET_ABSENT_OUTCOMES)


# Policy -> collector links: endpoints of a group a stored NEL policy names, once per policy and collector host
def nel_links(collectors):
    return (collectors[collectors["network_error_logging_group"]].dropna(subset=["collector_host"])
            .drop_duplicates(["trial_id", "origin_host", "network_anonymization_key_site", "collector_host"]))


# A crosstab with one column per fault, in MODES order, gaps as 0
def by_mode(index, modes):
    return pd.crosstab(index, modes).reindex(columns=MODES).fillna(0).astype(int)


# A one-column table of named values, for the few numbers a section states
def facts(values, name, caption):
    show(pd.DataFrame({"value": values}).rename_axis(name), caption=caption)


# One number for a table cell: whole numbers with separators, small ones to 3 significant digits
def _number(value):
    if pd.isna(value):
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if float(value).is_integer() or abs(value) >= 100:
        return f"{value:,.0f}"
    return f"{value:.3g}"


# Display a table: numbers formatted, shares as %, missing as -, optional caption
def show(df, caption=None, pct=("share",), hide_index=False, max_rows=None):
    from IPython.display import display
    if isinstance(df, pd.Series):
        df = df.to_frame()
    if max_rows:
        df = df.head(max_rows)
    # A named index becomes the first column, so the Styler prints no extra header row for its name;
    # a crosstab's column name goes too, its column headers already say what they are
    if df.index.nlevels == 1 and df.index.name and not hide_index:
        df = df.rename_axis(columns=None).reset_index()
        hide_index = True
    formats = {}
    for column in df.columns:
        if pd.api.types.is_bool_dtype(df[column]) or df[column].map(type).eq(bool).all():
            formats[column] = lambda v: "-" if pd.isna(v) else ("yes" if v else "no")
        elif column in pct or str(column).startswith("share"):
            formats[column] = lambda v: "-" if pd.isna(v) else f"{v:.1%}"
        elif pd.api.types.is_numeric_dtype(df[column]) and not pd.api.types.is_bool_dtype(df[column]):
            formats[column] = _number
        else:
            formats[column] = lambda v: f"{v:,}" if isinstance(v, (int, np.integer)) and not isinstance(v, bool) else v
    styler = df.style.format(formats, na_rep="-")
    styler = styler.set_table_styles([{"selector": "caption", "props": "caption-side: top; text-align: left; "
                                                                      "font-weight: bold; padding-bottom: 4px;"}])
    if caption:
        styler = styler.set_caption(caption)
    if hide_index:
        styler = styler.hide(axis="index")
    display(styler)


# A share as a percentage; below 1% one decimal, so a handful out of a thousand does not read as 0%
def pct(share):
    if share == 0:
        return "0%"
    if 0 < share < 0.001:
        return "<0.1%"
    # One decimal where whole percent would round a part up to 100%
    return f"{share:.1%}" if share < 0.01 or 0.995 <= share < 1 else f"{share:.0%}"


# Short figure labels for the codes, for paper-ready charts
LABELS = {
    "network_error_queued": "report queued", "ok_report_queued": "success report queued",
    "policy_recorded": "policy recorded", "no_policy_header": "no policy",
    "no_policy_header_third_party_found": "third-party policy only",
    "policy_header_unparseable": "invalid NEL header",
    "policy_header_unparseable_third_party_found": "invalid NEL header, third-party policy",
    "policy_without_collector": "no known collector",
    "policy_without_collector_third_party_found": "no known collector, third-party policy",
    "store_unreliable": "store unreliable", "target_unresolvable": "unresolvable", "target_unreachable": "unreachable",
    "failed": "failed", "inconclusive_no_queued_report": "no report (null)", "policy_expired": "expired during mode",
    "no_attempts_run": "not run", "not_run_rate_zero": "not run: rate 0", "not_run_policy_expired": "not run: expired",
    "not_run_no_received_ip_address": "not run: no stored address",
    "not_run_after_foreign_traffic": "not run: after foreign traffic",
    "netlog_unreadable": "NetLog unreadable", "no_reporting_info_in_netlog": "no reporting state",
    "blocked_before_network": "blocked before network", "probe_stalled": "probes stalled",
    "rule_lapsed": "firewall rule lapsed", "address_mismatch": "address mismatch", "foreign_traffic": "foreign traffic",
    "probe_did_not_fail": "fault not induced", "probe_did_not_complete": "probe incomplete",
    "not_probed_no_known_collector": "not probed: no known collector",
    "not_probed_no_stored_policy": "not probed: no stored policy",
    "not_probed_same_site_as_target": "not probed: same site as target",
    "not_probed_already_probed_as_third_party": "not probed: already probed",
    "not_probed_no_document_on_nak_site": "not probed: no page on its site",
    "none": "none", "http_status": "non-200 status", "navigation": "navigation failed", "dns": "DNS failure",
    "close_wedge": "browser close hung", "consent_guard": "consent page killed", "screenshot": "screenshot failed", "mode_error": "mode error",
    "trial_exception": "trial exception", "worker_crash": "worker crash",
    "no redirect": "none", "same_site": "same site", "cross_site": "cross site",
    "PLAYWRIGHT_TIMEOUT": "timeout", "PLAYWRIGHT_ERROR": "driver error",
}
WEDGE_LABELS = {"policy": "session 1", "probe": "session 2", "context.close": "close",
                "prepare_for_close": "pre-close", "already_gone": "exited"}


# A code's short figure label; a wedge "session:stage:signal" reads "session 2, close, SIGTERM"
def label(code):
    code = str(code)
    if code in LABELS:
        return LABELS[code]
    if code.count(":") == 2:
        return ", ".join(WEDGE_LABELS.get(part, part) for part in code.split(":"))
    return code


# share=True adds each bar's share of the bars' total, or of `of` when the bars are not parts of one whole
def hbar(series, xlabel, color=None, top=None, keep_order=False, explain=False, share=False, of=None):
    if not keep_order:
        series = series.sort_values(ascending=False)
    total = of or series.sum()
    if top:
        series = series.head(top)
    labels = [label(i) if explain else str(i) for i in series.index]
    _, ax = plt.subplots(figsize=(7.5, 0.9 + 0.32 * len(series)))
    values = series.to_numpy()[::-1]
    ax.barh(labels[::-1], values, color=color or COLORS["series"], height=0.7)
    texts = [f"{_number(v)} ({pct(v / total)})" if share and total else _number(v) for v in values]
    ax.bar_label(ax.containers[-1], labels=texts, padding=3, color=COLORS["text_secondary"], fontsize=9)
    ax.set_xlabel(xlabel)
    ax.grid(axis="y", visible=False)
    ax.margins(x=0.16 if share else 0.12)
    ax.set_ylim(-0.6, len(series) - 0.4)
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True))
    plt.tight_layout()
    plt.show()


# A legend 0.6 inch under the axis, clear of the x label whatever the figure height; the inline tight bbox keeps it in view
def legend_below(ax, *args, **kwargs):
    height = ax.get_position().height * ax.figure.get_figheight()
    ax.legend(*args, loc="upper center", bbox_to_anchor=(0.5, -0.6 / height), fontsize=8, **kwargs)


# Counts per row split into parts (a crosstab's columns), stacked; every part is named in the legend
# and every non-zero part carries its number, so each one can be read off the chart
def stack_hbar(table, xlabel, colors, explain=False):
    table = table.loc[table.sum(axis=1).sort_values(ascending=True).index]
    labels = [label(i) if explain else str(i) for i in table.index]
    fig, ax = plt.subplots(figsize=(8.5, 1.3 + 0.36 * len(table)))
    left = np.zeros(len(table))
    parts = []
    for column, color in zip(table.columns, colors):
        values = table[column].to_numpy(dtype=float)
        ax.barh(labels, values, left=left, color=color, height=0.7, edgecolor="white", linewidth=1.5, label=str(column))
        parts += [(y, l, v, color) for y, (l, v) in enumerate(zip(left, values)) if v > 0]
        left += values
    totals = [ax.text(total, y, f" {_number(total)}", va="center", fontsize=9, color=COLORS["text_secondary"])
              for y, total in enumerate(left)]
    ax.set_xlabel(xlabel)
    ax.grid(axis="y", visible=False)
    ax.margins(x=0.22)
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True))
    plt.tight_layout()
    # Up to four parts in one row, more in two rows
    legend_below(ax, ncol=len(table.columns) if len(table.columns) <= 4 else -(-len(table.columns) // 2))
    # A part's number goes inside it when it fits; the rest follow the bar's total in brackets,
    # in bar order and in their part's colour
    renderer = fig.canvas.get_renderer()
    narrow = {y: [] for y in range(len(table))}
    for y, start, value, color in parts:
        text = ax.text(start + value / 2, y, _number(value), ha="center", va="center", fontsize=8, color="white")
        x0, x1 = ax.transData.transform([(start, y), (start + value, y)])[:, 0]
        if text.get_window_extent(renderer).width + 4 > x1 - x0:
            text.remove()
            narrow[y].append((value, color))
    for y, rest in narrow.items():
        previous = totals[y]
        pieces = [("(", COLORS["text_secondary"])]
        for i, (value, color) in enumerate(rest):
            pieces += [(_number(value), color)] + ([(",", COLORS["text_secondary"])] if i < len(rest) - 1 else [])
        pieces.append((")", COLORS["text_secondary"]))
        # A bar of one part already says its number in the total
        if not rest or sum(p[0] == y for p in parts) == 1:
            continue
        for i, (piece, color) in enumerate(pieces):
            gap = 4 if i == 0 or (pieces[i - 1][0] == ",") else 0
            previous = ax.annotate(piece, xy=(1, 0.5), xycoords=previous, xytext=(gap, 0), textcoords="offset points",
                                   va="center", ha="left", fontsize=9, color=color,
                                   fontweight="bold" if piece not in "(,)" else "normal")
    plt.show()


# Blue sequential ramp, light (few) to dark (many)
BLUE_RAMP = plt.matplotlib.colors.LinearSegmentedColormap.from_list("blue", ["#e8f1fc", "#86b6ef", "#2a78d6", "#104281"])


# A crosstab as a grid of cells tinted by their value
def heatmap(table, xlabel="", ylabel="", explain=False):
    shade = table.astype(float)
    peak = np.nanmax(shade.to_numpy()) or 1
    rows = [label(i) if explain else str(i) for i in table.index]
    fig, ax = plt.subplots(figsize=(max(5.5, 1.4 * len(table.columns) + 3), 1.2 + 0.42 * len(table)))
    ax.imshow(np.nan_to_num(shade.to_numpy() / peak), cmap=BLUE_RAMP, vmin=0, vmax=1, aspect="auto")
    for i in range(len(table)):
        for j in range(len(table.columns)):
            value, level = table.iat[i, j], shade.iat[i, j]
            cell = "-" if pd.isna(value) or value == 0 else _number(value)
            ax.text(j, i, cell, ha="center", va="center", fontsize=8.5,
                    color="white" if pd.notna(level) and level / peak > 0.55 else COLORS["text"])
    ax.set_xticks(range(len(table.columns)), [str(c) for c in table.columns])
    ax.set_yticks(range(len(table)), rows)
    ax.tick_params(length=0, labelsize=9.5)
    ax.xaxis.tick_top()
    ax.set_xlabel(xlabel, labelpad=10)
    ax.xaxis.set_label_position("top")
    ax.set_ylabel(ylabel)
    ax.grid(False)
    for spine in ax.spines.values():
        spine.set_visible(False)
    plt.tight_layout()
    plt.show()


# Vertical bars for a small integer or ordered distribution, every value labelled
def vbar(series, xlabel, ylabel, color=None):
    _, ax = plt.subplots(figsize=(max(5.5, 1.0 * len(series) + 2.5), 3.4))
    ax.bar([str(i) for i in series.index], series.to_numpy(), color=color or COLORS["series"], width=0.7)
    ax.bar_label(ax.containers[-1], labels=[_number(v) for v in series.to_numpy()], padding=2,
                 color=COLORS["text_secondary"], fontsize=9)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.grid(axis="x", visible=False)
    ax.margins(y=0.12)
    ax.yaxis.set_major_locator(plt.MaxNLocator(integer=True))
    plt.tight_layout()
    plt.show()


# Sampling rates by order of magnitude, from "every request" to "never"
RATE_BANDS = ["1", "0.1 to <1", "0.01 to <0.1", "0.001 to <0.01", "below 0.001", "0"]


def rate_band(value):
    value = float(value)
    if value >= 1:
        return "1"
    if value <= 0:
        return "0"
    return ("0.1 to <1" if value >= 0.1 else "0.01 to <0.1" if value >= 0.01
            else "0.001 to <0.01" if value >= 0.001 else "below 0.001")


# Ordered blue steps (light -> dark), validated as an ordinal ramp against the light surface
BLUE_STEPS = ["#86b6ef", "#2a78d6", "#104281"]


# Spec-vs-Chromium tables: each cell starts with a verdict word, which sets a strong fill whose text clears 4.5:1
VERDICT_STYLE = {"OK": "background-color: #1f7a52; color: white",
                 "AGAINST SPEC": "background-color: #b42318; color: white",
                 "DIFFERS": "background-color: #b42318; color: white",
                 "EMPTY": "background-color: #e4e3df; color: #0b0b0b",
                 "MISSING": "background-color: #f5c542; color: #0b0b0b"}


def verdict_style(value):
    return next((style for word, style in VERDICT_STYLE.items() if str(value).startswith(word)), "")


def verdict_table(table, caption):
    from IPython.display import display
    display(table.reset_index().style
            .map(verdict_style, subset=list(table.columns))
            .set_caption(caption)
            .set_table_styles([{"selector": "caption", "props": "caption-side: top; text-align: left; "
                                                                 "font-weight: bold; padding-bottom: 4px;"}])
            .hide(axis="index"))

# One horizontal 100% bar split into parts, each labelled with its count and share
def part_bar(series, colors):
    total = series.sum()
    fig, ax = plt.subplots(figsize=(10, 1.9))
    left, small = 0, []
    for (name, value), color in zip(series.items(), colors):
        ax.barh([0], [value / total], left=left, color=color, height=0.6, edgecolor="white", linewidth=2)
        if value / total >= 0.06:
            ax.text(left + value / total / 2, 0, f"{name}\n{value:,} ({value / total:.0%})", ha="center",
                    va="center", fontsize=9, color="white")
        else:
            small.append((name, value, color))
        left += value / total
    ax.set_xlim(0, 1)
    ax.set_axis_off()
    # Parts too small to label inside are named in the legend
    if small:
        ax.legend([plt.Rectangle((0, 0), 1, 1, color=c) for _, _, c in small],
                  [f"{n}: {v:,} ({v / total:.1%})" for n, v, _ in small], loc="upper center",
                  bbox_to_anchor=(0.5, -0.05), ncol=len(small), fontsize=8)
    plt.tight_layout()
    plt.show()


# Ranked horizontal bars with the first one highlighted and the rest grey, each labelled with its share of `of`
def emphasis_bar(series, xlabel, of, top=10):
    series = series.sort_values(ascending=False).head(top)
    fig, ax = plt.subplots(figsize=(8, 0.9 + 0.34 * len(series)))
    colors = [COLORS["series"]] + [COLORS["muted"]] * (len(series) - 1)
    ax.barh([str(i) for i in series.index[::-1]], series.to_numpy()[::-1], color=colors[::-1], height=0.7)
    ax.bar_label(ax.containers[-1], labels=[f"{v:,} ({v / of:.1%})" for v in series.to_numpy()][::-1], padding=3,
                 color=COLORS["text_secondary"], fontsize=9)
    ax.set_xlabel(xlabel)
    ax.grid(axis="y", visible=False)
    ax.margins(x=0.18)
    plt.tight_layout()
    plt.show()

# max_age in seconds -> counts per lifetime bucket, in bucket order
def age_buckets(seconds):
    seconds = pd.Series(seconds).dropna()
    labels = [label for _, label in AGE_BUCKETS]
    edges = [0] + [edge for edge, _ in AGE_BUCKETS]
    binned = pd.cut(seconds, bins=edges, labels=labels, right=True, include_lowest=True)
    return binned.value_counts().reindex(labels, fill_value=0)


# A max_age in seconds as a person would say it: 100 s, 10 min, 4 h, 1 day, 30 days
def age_label(seconds):
    seconds = float(seconds)
    if seconds < 60 or (seconds < 3600 and seconds % 60):
        return f"{seconds:.0f} s"
    if seconds < 3600:
        return f"{seconds / 60:.0f} min"
    if seconds < 86_400:
        return f"{seconds / 3600:.0f} h"
    days = seconds / 86_400
    return f"{days:.0f} day" + ("s" if round(days) != 1 else "")


# The longest listed suffix of a host, so cdnjs.cloudflare.com finds cloudflare.com; a bare TLD never matches
def listed_suffix(host, table):
    labels = str(host or "").lower().rstrip(".").split(".")
    return next((".".join(labels[i:]) for i in range(len(labels) - 1) if ".".join(labels[i:]) in table), None)


# DuckDuckGo Tracker Radar (CC BY-NC-SA 4.0): entity_map.json for owners by displayName, categorized_trackers.csv for purposes
def tracker_radar_lists():
    import csv
    entities = json.loads((ANALYSIS / "entity_map.json").read_text())
    owner = {domain.lower(): e.get("displayName") or name for name, e in entities.items() for domain in e["properties"]}
    purpose = {}
    with open(ANALYSIS / "categorized_trackers.csv", newline="") as handle:
        for row in csv.DictReader(handle):
            categories = {column for column, flag in row.items() if column != "domain" and flag == "1"}
            if categories:
                purpose[row["domain"].lower()] = categories
    return owner, purpose


# The Tracker Radar purposes counted as tracking
TRACKING_PURPOSES = {"Advertising", "Ad Motivated Tracking", "Analytics", "Audience Measurement",
                     "Third-Party Analytics Marketing", "Session Replay", "Action Pixels"}


# Two exported runs compared (05_vantage, 06_reporting_endpoints): vantage label -> run id, in display order
VANTAGE_COLORS = [COLORS["first"], COLORS["third"]]


# One CSV from every run, tagged with its vantage and stacked
def paired(runs, name):
    return pd.concat([load(run, name).assign(vantage=vantage) for vantage, run in runs.items()], ignore_index=True)


# Where a stored policy's NEL reports go: the store's endpoints of its report_to group, plus that group's endpoints in
# the host's own Report-To headers. collector_hosts is wider (every group, CSP included), since the lab blackholes all
def nel_collector_hosts(policies, groups):
    key = ["vantage", "trial_id"] if "vantage" in policies and "vantage" in groups else ["trial_id"]
    named = {}
    for row in groups.dropna(subset=["collector_host"]).itertuples(index=False):
        for host in str(row.serving_hosts).split(";"):
            named.setdefault((*(getattr(row, k) for k in key), host, row.group_name), set()).add(row.collector_host)
    split = lambda s: set(s.split(";")) if isinstance(s, str) and s else set()
    return pd.Series([";".join(sorted(split(store) | named.get((*ids, host, group), set()))) or None
                      for store, host, group, *ids in zip(policies["collector_hosts_from_store"], policies["host"],
                                                          policies["group_name"], *(policies[k] for k in key))],
                     index=policies.index, dtype=object)


# One bar per vantage for each row of a table whose columns are the vantages, every bar labelled
# rank="max" orders by the larger side, so a row seen from one side only is not pushed out of the top
def pair_hbar(table, xlabel, explain=False, top=None, row=0.5, rank="sum"):
    table = table.loc[getattr(table, rank)(axis=1).sort_values(ascending=False).index]
    if top:
        table = table.head(top)
    table = table.iloc[::-1]
    labels = [label(i) if explain else str(i) for i in table.index]
    width = 0.8 / len(table.columns)
    # row: inches per pair of bars; a smaller one keeps a long chart readable on a report page
    fig, ax = plt.subplots(figsize=(8, 1.2 + row * len(table)))
    y = np.arange(len(table))
    # The first vantage sits on top of each pair
    for k, (column, color) in enumerate(zip(table.columns, VANTAGE_COLORS)):
        bars = ax.barh(y + (len(table.columns) - 1 - 2 * k) * width / 2, table[column], height=width, color=color,
                       label=str(column))
        # A zero is labelled too, so a side that never saw the row still says so
        ax.bar_label(bars, labels=[_number(v) for v in table[column]], padding=3, fontsize=8,
                     color=COLORS["text_secondary"])
    ax.set_yticks(y, labels)
    ax.set_xlabel(xlabel)
    ax.grid(axis="y", visible=False)
    ax.margins(x=0.12)
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True))
    plt.tight_layout()
    legend_below(ax, ncol=len(table.columns))
    plt.show()
