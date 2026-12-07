# referrer_policy_test

Every referrer in the crawls was cut to the page's origin. The crawls' documents send no `Referrer-Policy`, so that
could be Chromium's default policy (`strict-origin-when-cross-origin`) or NEL trimming the referrer itself. This
separates the two: the same probe, from the same document, under three referrer policies.

It reuses the lab's own launch, probe and parsing code (`browser.py`, `trial.py`, `nel.py`, `fault_server.py`) on one
domain, default `microsoft.com`, whose page stores `login.microsoftonline.com` under a cross-site key
(`failure_fraction` 1.0). That row is probed from inside the lab's own frame, `trial.FRAME_URL`
(`https://frame.nel-lab.test/nel-lab/frame?nel_ref=frame#nel-ref`), so the referrer under test is a URL of ours.

## Method

1. **Install** navigates to the domain once (the only real request), stores its policies in a fresh profile, picks a
   third-party policy (a cross-site one first, then the highest `failure_fraction`, or `--host`), and clears the
   profile's HTTP cache and service workers.
2. **Probe**, once per arm, loads a stub page at `https://<site>/nel-lab/page?nel_ref=page#nel-ref`, nests the frame
   in it on the cross-site path, and fetches three probe URLs of the third party from that document, exactly as the
   crawls do. Every document is served locally, and its only difference per arm is the `Referrer-Policy` header:

   | arm | `Referrer-Policy` | referrer if NEL follows the policy |
   |---|---|---|
   | `default` | none, as in the crawls | `https://frame.nel-lab.test/` |
   | `unsafe-url` | `unsafe-url` | `https://frame.nel-lab.test/nel-lab/frame?nel_ref=frame` |
   | `no-referrer` | `no-referrer` | empty |

   On a same-site row (`--domain ru.nl`) the fetch runs in the stub page itself, so read the page URL there instead.

Each probe is `dns_unresolved`: the probed host and every collector the profile knows are mapped to `~NOTFOUND`, so
nothing leaves the machine. It needs no root. The served `Referrer-Policy` of the fetching document is read back from
the NetLog, so an arm whose document did not carry its policy is an instrument failure, not a result. The document URLs
are ours, so a full-URL referrer is an observation about Chromium, never a finding about a real page.

| verdict | meaning |
|---|---|
| `report_queued` | the policy produced a report; read `referrers` |
| `no_report_queued` | the probe failed as intended and no report was queued |
| `instrument_failure_*` | the NetLog was unreadable, the policy was not served, or the probe did not fail |

## Run it

```bash
source .venv/bin/activate
python referrer_policy_test/referrer.py run                       # microsoft.com
python referrer_policy_test/referrer.py run --domain X --host Y   # another third-party policy
```

Results are in `runs/<time>/results.json`; each arm's artefacts in `runs/<time>/probe-<arm>/`. The profile is deleted at
the end.
