"""Every Chromium launch"""

import contextlib
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from typing import NamedTuple

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import TimeoutError as PlaywrightTimeout
from playwright.sync_api import sync_playwright

# Chromium's version format: four dot-separated integers
VERSION_PATTERN = re.compile(r"\b\d+\.\d+\.\d+\.\d+\b")


# The launched binary's version and raw --version line; None when unknown
def chromium_version(executable: str) -> tuple[str | None, str | None]:
    try:
        done = subprocess.run([executable, "--version"], capture_output=True,
                              text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None, None
    raw = (done.stdout or done.stderr).strip() or None
    match = VERSION_PATTERN.search(raw or "")
    return (match.group(0) if match else None), raw


# Every session is headed
HEADLESS = False

# Consecutive timeouts that end a batch
MAX_CONSECUTIVE_STALLS = 3

# Ceiling on session 1's one navigation to the target
NAVIGATION_TIMEOUT_MS = 20_000

# Ceiling on the whole teardown
CLOSE_TIMEOUT_S = 60

# SIGTERM grace before SIGKILL; the NetLog and stores finish in this window
KILL_GRACE_S = 15

# Known CMP accept-all buttons, tried before any label match
CONSENT_SELECTORS = (
    "#onetrust-accept-btn-handler",                              # OneTrust
    "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll",    # Cookiebot
    "#CybotCookiebotDialogBodyButtonAccept",                     # Cookiebot, older
    "#didomi-notice-agree-button",                               # Didomi
    ".qc-cmp2-summary-buttons button[mode=primary]",             # Quantcast
    ".fc-cta-consent",                                           # Google Funding Choices
    "[data-testid=uc-accept-all-button]",                        # Usercentrics
    "#truste-consent-button",                                    # TrustArc
    ".sp_choice_type_11",                                        # Sourcepoint, in its iframe
    "#cmpbntyestxt", "#cmpwelcomebtnyes a",                      # consentmanager
    ".cky-btn-accept",                                           # CookieYes
    "#cookie_action_close_header",                               # GDPR Cookie Consent
    ".osano-cm-accept-all",                                      # Osano
    "#axeptio_btn_acceptAll",                                    # Axeptio
    ".iubenda-cs-accept-btn",                                    # iubenda
)

# Whole button texts that accept; never matched as a substring
CONSENT_LABELS = re.compile(
    r"^\s*(accept( all( cookies)?)?|accept (and|&) (close|continue)|allow( all)?( cookies)?"
    r"|(i )?agree|agree (and|&) (close|continue)|ok(ay)?|got it|i understand"
    r"|(alles |alle cookies )?accepteren|akkoord|ja, ik ga akkoord|cookies toestaan|alles toestaan"
    r"|alle (akzeptieren|annehmen|erlauben)|akzeptieren|einverstanden|zustimmen"
    r"|tout accepter|accepter( (et fermer|tout))?|j'accepte"
    r"|aceptar( todo| todas)?|acepto|accetta( tutto| tutti)?|accetto"
    r"|aceitar( todos)?|zaakceptuj( wszystkie)?|godkänn alla|acceptera alla|accepter alle"
    r"|hyväksy kaikki|přijmout vše|elfogadom|принять( все)?|согласен)\s*[.!]?\s*$",
    re.IGNORECASE)

# A label match counts only inside a container that names cookies or consent; "privacy" alone is too common
CONSENT_CONTEXT = re.compile(
    r"cookie|consent|gdpr|toestemming|einwilligung|consentimiento|consenso|tracking|файлы", re.IGNORECASE)

# How long to poll for a banner; CMPs inject after domcontentloaded
CONSENT_SEARCH_MS = 3_000

# Ceiling on the click itself
CONSENT_CLICK_TIMEOUT_MS = 2_000

# Extra settle after a click, for the third parties it unlocks; nothing without one
CONSENT_WAIT_MS = 5_000

# Teardown ceiling for a session 1 that clicked; far more is in flight
CONSENT_CLOSE_TIMEOUT_S = 120

# Ceiling on the whole consent search; its page calls take no timeout, so past this the renderers are killed
CONSENT_GUARD_S = 30

# Grace after the renderer kill before the browser is killed too; a blocked main thread can outlive its renderer
CONSENT_ESCALATE_S = 15


# One Playwright driver per trial, passed down as `pw`
driver = sync_playwright


# Cancel what the page still has running, then close it
def prepare_for_close(context, page) -> None:
    try:
        page.goto("about:blank", wait_until="commit", timeout=5_000)
    except PlaywrightError:
        pass
    for open_page in list(context.pages):
        try:
            # run_before_unload is False by default, so no handler can hold the close
            open_page.close()
        except PlaywrightError:
            pass


# Everything one Chromium launch needs
class Launch(NamedTuple):
    profile: Path
    executable: str
    # Filled in per batch
    netlog: Path | None = None
    # Session 2 only, set per mode
    resolver_rule: str | None = None
    # Pin for the fault server's throwaway certificate
    spki_pin: str | None = None
    # Port declared public so loopback documents pass Local Network Access
    public_port: int | None = None


# QUIC off keeps faults on TCP/DNS; IncludeSensitive keeps the headers
def flags(spec: Launch) -> list[str]:
    args = [
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-quic",
        f"--log-net-log={spec.netlog.resolve()}",
        "--net-log-capture-mode=IncludeSensitive",
    ]
    if spec.resolver_rule:
        args.append(f"--host-resolver-rules={spec.resolver_rule}")
    if spec.spki_pin:
        args.append(f"--ignore-certificate-errors-spki-list={spec.spki_pin}")
    # Loopback documents would trip Local Network Access, so declare them public
    if spec.public_port:
        args.append(f"--ip-address-space-overrides=127.0.0.1:{spec.public_port}=public")
    return args


# Launch Chromium; the caller's close writes polledData and commits stores
def launch(playwright, spec: Launch):
    context = playwright.chromium.launch_persistent_context(
        user_data_dir=str(spec.profile.resolve()),
        executable_path=spec.executable,
        headless=HEADLESS,
        args=flags(spec),
    )
    page = context.pages[0] if context.pages else context.new_page()
    return context, page


# The profile's main browser process, or with `kind` its --type=<kind> children
def browser_pids(profile: Path, kind: str | None = None) -> list[int]:
    needle = f" --user-data-dir={profile.resolve()} "
    pids = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            argv = entry.joinpath("cmdline").read_bytes().decode("utf-8", "replace")
        except OSError:
            # It exited between the listing and the read
            continue
        # Chromium may rewrite its cmdline into one space-joined string, so match on the joined form
        line = " " + " ".join(argv.split("\0")) + " "
        if needle not in line:
            continue
        types = re.findall(r" --type=(\S+)", line)
        if (kind is None and not types) or (kind is not None and kind in types):
            pids.append(int(entry.name))
    return pids


# Kill the block's renderers if it outlives timeout_s, then the browser, then abandon the trial, each only if the last freed nothing
@contextlib.contextmanager
def renderer_watchdog(profile: Path, timeout_s: float):
    finished = threading.Event()
    # renderers: pids killed; browser: kill_browser()'s result, set only on escalation
    guard: dict = {"renderers": [], "browser": None}

    def watchdog() -> None:
        if finished.wait(timeout_s):
            return
        # A pending page call can't be cancelled from another thread; a dead renderer usually makes it raise
        for pid in browser_pids(profile, "renderer"):
            try:
                os.kill(pid, signal.SIGKILL)
                guard["renderers"].append(pid)
            except OSError:
                pass
        if finished.wait(CONSENT_ESCALATE_S):
            return
        # Still stuck: only the browser's exit closes the pipe the call waits on; the store may go with it
        guard["browser"] = kill_browser(profile)
        if finished.wait(KILL_GRACE_S):
            return
        abandon(f"consent search still stuck {KILL_GRACE_S}s after its browser was killed: {profile}")

    watcher = threading.Thread(target=watchdog, daemon=True)
    watcher.start()
    try:
        yield guard
    finally:
        finished.set()
        watcher.join(KILL_GRACE_S + 5)


# SIGTERM, then SIGKILL if it lingers; returns the pids and the signal used
def kill_browser(profile: Path) -> dict:
    pids = browser_pids(profile)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.monotonic() + KILL_GRACE_S
    while time.monotonic() < deadline:
        if not any(Path(f"/proc/{pid}").exists() for pid in pids):
            break
        time.sleep(0.2)
    used = "SIGTERM"
    for pid in pids:
        if Path(f"/proc/{pid}").exists():
            used = "SIGKILL"
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    return {"pids": pids, "signal": used if pids else None}


# Exit code of a worker that abandoned its trial; not an interrupt code, so the parent records a worker_crash
ABANDON_EXIT = 3


# Last resort: a Playwright call that outlived its browser never returns, and killing the driver only
# makes every later call hang instead, so end the process; the parent records the crash and its stderr
def abandon(reason: str) -> None:
    print(f"trial abandoned, {reason}", file=sys.stderr, flush=True)
    os._exit(ABANDON_EXIT)


# Stuck closes recorded by the watchdog thread
CLOSE_WEDGES: list[dict] = []


# The stuck closes of the launches inside the block, and only those
@contextlib.contextmanager
def watch_close_wedges():
    CLOSE_WEDGES.clear()
    wedges: list[dict] = []
    try:
        yield wedges
    finally:
        wedges.extend(CLOSE_WEDGES)
        CLOSE_WEDGES.clear()


# Bounded teardown: kill the browser if the close hangs
def shutdown(context, page, spec: Launch, timeout_s: float = CLOSE_TIMEOUT_S) -> None:
    stage = "prepare_for_close"
    killed = threading.Event()
    finished = threading.Event()

    def watchdog() -> None:
        if finished.wait(timeout_s):
            return
        killed.set()
        # Signal the browser: the pending close can't be cancelled from another thread
        result = kill_browser(spec.profile)
        # Recorded for the artefacts; a worker's stderr is discarded
        CLOSE_WEDGES.append({"stage": stage, "pids": result["pids"],
                             "signal": result["signal"], "timeout_s": timeout_s,
                             "netlog": spec.netlog.name if spec.netlog else None})
        print(f"close wedged in {stage} after {timeout_s}s, {result['signal']} "
              f"{result['pids']}: {spec.profile}", file=sys.stderr, flush=True)
        if finished.wait(KILL_GRACE_S):
            return
        abandon(f"close stuck in {stage} {KILL_GRACE_S}s after its browser was killed: {spec.profile}")

    watcher = threading.Thread(target=watchdog, daemon=True)
    watcher.start()
    try:
        prepare_for_close(context, page)
        stage = "context.close"
        context.close()
    except PlaywrightError:
        if killed.is_set():
            return
        # The browser died on its own before the close: record it like a wedge, so a ruined batch is retried
        if browser_gone(spec.profile):
            CLOSE_WEDGES.append({"stage": stage, "pids": [], "signal": "already_gone", "timeout_s": None,
                                 "netlog": spec.netlog.name if spec.netlog else None})
            print(f"browser already gone at {stage}: {spec.profile}", file=sys.stderr, flush=True)
            return
        raise
    finally:
        finished.set()
        watcher.join(KILL_GRACE_S + 5)


# True once no browser process for this profile remains; an exiting one gets a moment to go
def browser_gone(profile: Path, wait_s: float = 2.0) -> bool:
    deadline = time.monotonic() + wait_s
    while browser_pids(profile):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.1)
    return True


# Run one batch; `probe` returns "ok", "failed" or "stalled" per URL
def run_probes(page, urls: list[str], settle_ms: int, probe) -> list[bool]:
    # True where the probe failed
    results = []
    stalls = 0
    for url in urls:
        outcome = probe(page, url)
        results.append(outcome != "ok")
        if outcome == "stalled":
            stalls += 1
        else:
            stalls = 0
        if stalls >= MAX_CONSECUTIVE_STALLS:
            break
    # No gap between probes; settle once so every report is cached before shutdown
    page.wait_for_timeout(settle_ms)
    return results

# Session 1: visit the target in a fresh profile and capture the headers
def collect_headers(pw, spec: Launch, screenshot: Path, url: str,
                    settle_ms: int) -> dict:
    responses: list[dict] = []
    # The main document's final status, or the error the navigation hit
    navigation = {"document_status": None, "document_url": None, "redirect_chain": None,
                  "error": None, "error_full": None, "error_type": None,
                  "screenshot_error": None}
    # None when no search ran: the navigation itself failed
    consent = None
    context, page = launch(pw, spec)
    try:
        context.on("response", lambda response: responses.append({
            "url": response.url,
            "status": response.status,
            "headers": response.headers,
        }))
        try:
            document = page.goto(url, wait_until="domcontentloaded",
                                 timeout=NAVIGATION_TIMEOUT_MS)
            # goto returns None only for same-document navigations
            if document is not None:
                navigation["document_status"] = document.status
                navigation["document_url"] = document.url
                navigation["redirect_chain"] = redirect_chain(document)
        except PlaywrightError as error:
            # First line for the outcome logic, full text for the record
            navigation["error"] = str(error).splitlines()[0]
            navigation["error_full"] = str(error)
            navigation["error_type"] = type(error).__name__
        # True once the consent guard fired; the page is dead from then on
        guarded = False
        if navigation["error"] is None:
            # Renderers die first, so the browser can still commit the store at close
            with renderer_watchdog(spec.profile, CONSENT_GUARD_S) as guard:
                consent = accept_consent(page)
            guarded = bool(guard["renderers"] or guard["browser"])
            if guard["browser"]:
                consent.update(renderer_killed=guard["renderers"], browser_killed=guard["browser"]["signal"],
                               error=f"page unresponsive after {CONSENT_GUARD_S}s, renderers and then "
                                     f"the browser killed")
            elif guarded:
                consent.update(renderer_killed=guard["renderers"],
                               error=f"page unresponsive after {CONSENT_GUARD_S}s, renderers killed")
            # Only a page that clicked waits longer
            if consent["clicked"]:
                page.wait_for_timeout(CONSENT_WAIT_MS)
        final_url = page.url
        if guarded:
            # The page crashed with its renderers: every page call now raises, and nothing is left to settle
            navigation["screenshot_error"] = "page crashed: killed by the consent guard"
        else:
            page.wait_for_timeout(settle_ms)
            try:
                page.screenshot(path=str(screenshot.resolve()))
            except PlaywrightError as error:
                # Recorded so a missing screenshot is never silent
                navigation["screenshot_error"] = str(error)
    finally:
        clicked = bool(consent and consent["clicked"])
        shutdown(context, page, spec,
                 timeout_s=CONSENT_CLOSE_TIMEOUT_S if clicked else CLOSE_TIMEOUT_S)
    return {"responses": responses, "final_url": final_url, "consent": consent, **navigation}


# Find a cookie prompt in any frame and click its accept button; never raises
def accept_consent(page) -> dict:
    result = {"found": False, "clicked": False, "method": None, "match": None,
              "frame_host": None, "error": None, "clicked_utc": None, "renderer_killed": None,
              "browser_killed": None}
    deadline = time.monotonic() + CONSENT_SEARCH_MS / 1000
    while True:
        for frame in list(page.frames):
            try:
                hit = consent_button(frame)
            except PlaywrightError:
                # A frame detached mid-search; the next pass sees the rest
                continue
            if hit is None:
                continue
            locator, method, match = hit
            result.update(found=True, method=method, match=match,
                          frame_host=urlsplit(frame.url).hostname)
            clicked_at = time.time()
            try:
                locator.click(timeout=CONSENT_CLICK_TIMEOUT_MS)
            except PlaywrightError as error:
                result["error"] = str(error).splitlines()[0]
                return result
            result.update(clicked=True,
                          clicked_utc=datetime.fromtimestamp(clicked_at, timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
            return result
        if time.monotonic() >= deadline:
            return result
        page.wait_for_timeout(250)


# The first visible accept button in one frame: a known CMP selector, else a whole-text label
def consent_button(frame):
    # One round trip for the common case of no CMP in this frame
    if frame.locator(", ".join(CONSENT_SELECTORS)).count():
        for selector in CONSENT_SELECTORS:
            locator = frame.locator(selector).first
            if locator.count() and locator.is_visible():
                return locator, "selector", selector
    candidates = frame.locator("button, [role=button], a, input[type=button], input[type=submit]")
    texts = candidates.evaluate_all(
        "els => els.map(e => (e.innerText || e.value || '').trim().slice(0, 60))")
    for index, text in enumerate(texts):
        if not text or not CONSENT_LABELS.match(text):
            continue
        locator = candidates.nth(index)
        if not locator.is_visible():
            continue
        # The nearest dialog-like ancestor, else a few levels up but never <body>, must be about cookies
        context = locator.evaluate(
            "el => { let n = el; for (let i = 0; i < 6 && n.parentElement && n.parentElement !== document.body; i++)"
            " n = n.parentElement;"
            " const box = el.closest('[role=dialog],[aria-modal],dialog,[id*=cookie i],[class*=cookie i],"
            "[id*=consent i],[class*=consent i]') || n;"
            " return (box.id + ' ' + box.className + ' ' + (box.innerText || '')).slice(0, 4000); }")
        if CONSENT_CONTEXT.search(context or ""):
            return locator, "label", text
    return None


# The document's HTTP redirect hops, first to last; JS redirects not included
def redirect_chain(document) -> list[dict] | None:
    hops = []
    try:
        request = document.request
        while request is not None:
            response = request.response()
            hops.append({"url": request.url,
                         "status": response.status if response else None,
                         "location": response.headers.get("location") if response else None})
            request = request.redirected_from
    except PlaywrightError:
        return None
    return list(reversed(hops))


# One probe of the target's own policy: a top-level navigation
def navigate_probe(page, url: str) -> str:
    try:
        page.goto(url, wait_until="commit", timeout=30_000)
    except PlaywrightTimeout:
        return "stalled"
    except PlaywrightError:
        return "failed"
    return "ok"


# One probe of a third-party policy: a no-cors fetch from the target's page
def fetch_probe(page, url: str, timeout_ms: int) -> str:
    return page.evaluate(
        """async ({u, ms}) => {
            try {
                await fetch(u, {mode: "no-cors", cache: "no-store",
                                signal: AbortSignal.timeout(ms)});
                return "ok";
            } catch (e) {
                return e && e.name === "TimeoutError" ? "stalled" : "failed";
            }
        }""", {"u": url, "ms": timeout_ms})


# Nest a cross-site iframe; fetches inside it use the cross_site NAK
def attach_cross_site_frame(page, frame_url: str, timeout_ms: int):
    handle = page.evaluate_handle(
        """({url, ms}) => new Promise(resolve => {
            const frame = document.createElement('iframe');
            const done = () => resolve(frame);
            frame.addEventListener('load', done);
            frame.addEventListener('error', done);
            // Always resolves: a frame that never loads must not hang the batch
            setTimeout(done, ms);
            frame.src = url;
            document.body.appendChild(frame);
        })""", {"url": frame_url, "ms": timeout_ms})
    element = handle.as_element()
    frame = element.content_frame() if element else None
    # Load events fire even on failure, so check the frame's URL instead
    origin = "/".join(frame_url.split("/")[:3])
    if frame is None or not frame.url.startswith(origin):
        raise RuntimeError(f"cross-site frame did not load: {frame_url}")
    return frame


# Launch, probe and close; `prepare` returns the page or frame to probe in
def one_batch(pw, spec: Launch, urls: list[str], settle_ms: int,
              probe, prepare=None) -> list[bool]:
    context, page = launch(pw, spec)
    try:
        where = prepare(page) if prepare else page
        results = run_probes(where, urls, settle_ms, probe)
    finally:
        shutdown(context, page, spec)
    return results


# Session 2 against the target's own policy, one batch
def probe_batch(pw, spec: Launch, urls: list[str], settle_ms: int) -> list[bool]:
    return one_batch(pw, spec, urls, settle_ms, navigate_probe)


# Same-site third-party policy: fetch from the target's page, not goto
def probe_batch_subresource(pw, spec: Launch, page_url: str, urls: list[str],
                            settle_ms: int, probe_timeout_ms: int) -> list[bool]:
    # The target resolves to the local stub server, so this sends it nothing
    def prepare(page):
        page.goto(page_url, wait_until="commit", timeout=60_000)
        return page

    return one_batch(pw, spec, urls, settle_ms,
                     lambda page, url: fetch_probe(page, url, probe_timeout_ms), prepare)


# Cross-site third-party policy: fetch from inside a nested frame
def probe_batch_cross_site(pw, spec: Launch, page_url: str, frame_url: str,
                           urls: list[str], settle_ms: int,
                           probe_timeout_ms: int) -> list[bool]:
    # domcontentloaded rather than commit: the iframe needs a body to append to
    def prepare(page):
        page.goto(page_url, wait_until="domcontentloaded", timeout=60_000)
        # A Frame has evaluate and wait_for_timeout too, so run_probes works as is
        return attach_cross_site_frame(page, frame_url, probe_timeout_ms)

    return one_batch(pw, spec, urls, settle_ms,
                     lambda frame, url: fetch_probe(frame, url, probe_timeout_ms), prepare)
