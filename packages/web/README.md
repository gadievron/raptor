# RAPTOR Web Scanner

A web application security scanner built into RAPTOR. It does two things: runs risk-tiered checks mapped to ASVS 5.0 against any target, and uses an LLM to generate and evaluate injection payloads against discovered parameters and forms. It works unauthenticated or with a live session.

When the LLM transport proxy is active, a web scan registers its target host
before preflight. This permits connectivity to the configured target without
changing the scanner's exact-origin scope. The target URL may use HTTP or HTTPS
and any port supported by the configured transport.

That proxy carries HTTPS only. Requests to an `http://` target follow the proxy
settings that you started RAPTOR with (`HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`)
and go directly to the target without them. With only `HTTPS_PROXY` set, the
browser of `--browser` uses that one.

Use repeatable `--required-host HOST` or comma-separated
`RAPTOR_WEB_REQUIRED_HOSTS` for additional DNS hosts needed by a login flow.
These hosts are admitted to the transport proxy and do not expand the scanner's
or browser's origin scope. A host applies to HTTP and HTTPS on any port; the
underlying transport still determines which protocols it can carry.

For a lab requiring `X-Origin-Verify`, put the 64-character value in an
owner-only file (mode `0600`) and pass `--origin-verify-file FILE`, or set
`RAPTOR_ORIGIN_VERIFY_FILE`. The value is sent on target requests only, never to a login host or after a
redirect to another origin.
Opt-in ffuf and nuclei phases receive it through their private config files.

---

## Quick start

```bash
# Unauthenticated scan
python3 raptor.py web --url https://target.example.com

# Bounded smoke test against a lab target
python3 raptor.py web --url https://target.example.com --no-llm \
  --max-depth 1 --max-pages 10 \
  --max-fuzz-urls 2 --max-fuzz-params 8 --max-fuzz-forms 1

# An application on this computer or an internal network: in a terminal of your
# own, not in an agent session (see docs/commands.md, also for scheduled jobs)
python3 raptor.py web --url http://localhost:3000

# With a project (results go into the project output directory)
python3 raptor.py project create myapp --target https://target.example.com
python3 raptor.py project use myapp
python3 raptor.py web --url https://target.example.com

# Authenticated -- form login
python3 raptor.py web --url https://target.example.com \
  --auth-mode form --login-url /login \
  --username admin --password secret

# Authenticated -- MFA/SSO apps (log in manually, export cookies from devtools)
python3 raptor.py web --url https://target.example.com \
  --auth-mode cookie --cookies "session=abc123; csrftoken=xyz"

# Authenticated -- bearer/JWT token
python3 raptor.py web --url https://target.example.com \
  --auth-mode bearer --token "eyJhbGci..."

# Full pipeline: map the attack surface first, then validate findings after
python3 raptor.py web --url https://target.example.com --understand --validate

# Opt-in external content discovery and second-opinion validation
python3 raptor.py web --url https://target.example.com \
  --ffuf-wordlist /path/to/words.txt \
  --validator nuclei
```

---

## How it works

Seven phases run in sequence.

### Phase 0: Preflight
Checks the target responds. Resets defense telemetry.

Every run also creates a scope receipt. It records the exact origin RAPTOR is
allowed to touch, the highest approved action level (`passive`, `active`, or
`intrusive`), and any individually approved tools. The default is `active`,
which preserves the current bounded scanner flow. Anything outside that origin
is refused before the request or external tool runs.

`passive` still allows same-origin discovery, crawling and passive checks, but
skips the injection/fuzzing phase and blocks external active tools such as
`ffuf` and `nuclei`. `active` is the normal scanner mode. `intrusive` is
reserved for future adapters such as `sqlmap`, and is not needed for the
current built-in flow.

### Phase 1: Authentication
Four modes are supported:

| Mode | When to use |
|---|---|
| `none` | Unauthenticated scan (default) |
| `form` | Standard login form with username and password |
| `bearer` | JWT or opaque token |
| `cookie` | MFA, SSO, CAPTCHA -- log in manually and export cookies |
| `basic` | HTTP Basic |

MFA is not automated, and that is deliberate. Automating it means storing TOTP seeds or hooking into authenticator apps, which creates a new security risk and breaks constantly as providers update their flows. The practical answer is cookie import: log in through a browser, copy the session cookies from devtools, pass them via `--cookies`. Burp Suite, Caido, and ZAP all handle MFA the same way.

### Phase 2: Discovery
Before crawling, the scanner tries to find things a link-follower would miss:

- `robots.txt` Disallow paths
- `sitemap.xml` (recursively, including sitemap index files)
- ~200 common admin, debug, config, and backup paths probed in parallel
- JavaScript route extraction from inline scripts and external bundles
- GraphQL introspection and OpenAPI/Swagger spec detection
- Tech stack fingerprinting from response headers, cookies, and HTML

### Phase 3: Crawl
Recursive HTML crawler seeded with Phase 2 results. Follows links, parses forms, extracts inline JS endpoints. Stays within the configured origin, rate-limits requests, and handles redirects without following them off-target.

If `--ffuf-wordlist` is supplied, a narrow sandboxed `ffuf` pass runs between
discovery and crawl. Any in-scope paths it finds are fed back into the crawler.
The tool is represented through the same adapter and scope-receipt layer as the
built-in client, so copied configs cannot quietly point it at another host.

`ffuf` and `nuclei` can only reach `https` targets on port 443. For any other
target they are not started. The closing summary and the report then name the
phase as not covered, with the reason; the rest of the scan goes on. A phase in
which the tool got no answer from the target is named in the same way.

### Phase 4: Security checks (unauthenticated)

Checks organised by ASVS 5.0 category. Each declares the risk tier its
requests need — passive (benign requests and response inspection only),
active (crafted probe values: login POSTs, desync frames, `__proto__`
bodies), or intrusive (may change target state) — and the scope
receipt's `--approval-level` gates which tiers actually run. The
default `active` level therefore DOES send attack-shaped probe values;
pass `--approval-level passive` for observation-only scans.

**V14.4 -- Security headers**
CSP (including unsafe-inline and wildcard analysis), HSTS and its max-age, X-Content-Type-Options, X-Frame-Options and CSP frame-ancestors, Referrer-Policy, Permissions-Policy, server version disclosure via Server and X-Powered-By.

**V14.5 -- CORS**
Wildcard origin with credentials, reflected origin with credentials, null origin, sensitive headers in Access-Control-Expose-Headers.

**V3 -- Session management**
Secure, HttpOnly, and SameSite cookie flags; session token in URL; session fixation in authenticated mode (pre/post-login token rotation check).

**V9 -- TLS**
HTTP to HTTPS redirect, mixed content in HTTPS pages.

**V7/V8 -- Information disclosure**
Stack traces in error responses, `.git/HEAD` and `.git/config` exposure, `.env` files, Spring Boot actuator endpoints (`/actuator/env`, `/actuator/heapdump`), phpinfo pages, directory listing, verbose HTTP methods via OPTIONS.

**V2 -- Authentication**
Default credentials (admin/admin, admin/password, admin/blank), account enumeration via response body or status code differences, brute-force protection via repeated failed login attempts.

**V13 -- API security**
GraphQL introspection enabled, OpenAPI/Swagger spec publicly accessible, verbose API error responses from malformed input, mass assignment via JSON body (authenticated mode).

**Infrastructure-layer checks**
This is where most scanners stop looking. These checks follow the methodology James Kettle documented at PortSwigger Research:

- Host header injection (X-Forwarded-Host, X-Host and others reflected in body or Location)
- Password reset link poisoning via host header
- Web cache poisoning via unkeyed headers (X-Forwarded-Host, X-Original-URL, X-Rewrite-URL)
- Web cache deception on authenticated endpoints
- HTTP request smuggling probes (CL.TE, TE.CL, CL.0) via raw socket
- Server-side prototype pollution via `__proto__` in JSON bodies and query strings
- OAuth open redirect in redirect_uri
- OAuth missing state parameter
- SSRF via URL-shaped parameters and proxy headers

### Phase 5: Authenticated checks
The same registry, filtered to checks that require a live session. Session fixation, mass assignment.

### Phase 6: Injection and fuzzing
The LLM generates payloads per parameter per vulnerability class. Five classes by default: SQL injection, XSS, SSTI, command injection, path traversal.

The response analysis requires actual exploitation evidence, not keyword matching. That distinction matters in practice. A page about SQL injection will have the word "SQL" in it. RAPTOR now uses a three-gate web oracle before it promotes a hit:

1. Send a benign baseline request for the same endpoint and parameter.
2. Send the attack payload.
3. Confirm only if the attack response contains a real exploitation signal that was not already present in the baseline, with a recorded baseline/attack diff.

The check only flags if the response contains an unambiguous server-side signal:

- SQLi: MySQL/PostgreSQL/Oracle error messages
- XSS: payload appears verbatim and unescaped in the response body
- SSTI: `{{7*7}}` evaluates to `49` in the response
- Command injection: `/etc/passwd` content, `uid=` output
- Path traversal: actual file content (`root:x:0:0`, `[boot loader]`)

Findings are grouped by endpoint and vulnerability type. Fourteen vulnerable parameters on the same endpoint produce one finding with all parameters listed, not fourteen near-identical entries.

Without an LLM, Phase 6 falls back to a small static payload list and the same evidence-based response analysis.

Phase 6 has its own request budget because crawl limits and fuzzing limits are
different things. `--max-pages` controls how much surface discovery visits;
`--max-fuzz-urls`, `--max-fuzz-params`, and `--max-fuzz-forms` control the
endpoint x parameter x payload cross-product used by injection testing.

### Phase 7: Report
Output directory gets:
- `web_findings.json` -- findings in RAPTOR's native schema
- `web_scan_report.json` -- full summary
- `discovery.json` -- discovered URLs, fingerprint, API specs
- `crawl_results.json` -- pages, forms, parameters
- `web-session-context.json` -- sanitized session/application context for downstream agents
- `verified-outcomes.json` -- web findings mapped into RAPTOR's shared oracle record
- `context-guard-report.json` -- what context was allowed, blocked, redacted and treated as untrusted
- `research_landscape.json` -- PortSwigger archive-derived coverage map and target-aware priorities
- `defense-telemetry.json` -- LLM defense signals (injection hit rate, schema rejection rate)
- `scope-receipt.json` -- operator-authorised target origin and approval level
- `web-execution-policy.json` -- allowed/denied live actions and recent decisions
- `web-tool-adapters.json` -- built-in and external web capabilities, risk and availability
- `web-evidence-ledger.json` -- finding-by-finding baseline, attack, diff and replay context
- `external-validator-results.json` -- opt-in second-opinion validator results, when used

---

## Output and findings

Findings use RAPTOR's standard schema. Run `python3 raptor.py project findings` to see findings merged across all runs on the active project.

Severity: `critical`, `high`, `medium`, `low`, `informational`.

Injection findings from Phase 6 get `status: needs_review`. Pass `--validate` to run the validation pipeline on them. Because Phase 6 only reports when a live HTTP oracle observes exploitation evidence, these findings also carry structured confirmation fields for later `VerifiedOutcome` integration:

- `confirmed: true`
- `target_url`
- `confirmation_payload`
- `response_evidence`
- `baseline_evidence`
- `attack_evidence`
- `diff_summary`
- `attack_vector`
- `cwe_id`
- `oracle: web`
- `reproducible: false`

`reproducible` is false because live web responses are point-in-time observations rather than deterministic sandbox witnesses or ZKPoX-provable artefacts.

`verified-outcomes.json` is the bridge into RAPTOR's shared evidence memory. A confirmed web finding becomes:

```json
{
  "oracle": "web",
  "status": "verified",
  "reproducible": false,
  "evidence": {
    "target_url": "https://target.example.com/search",
    "payload": "' OR 1=1--",
    "response_evidence": "You have an error in your SQL syntax",
    "diff_summary": "baseline HTTP 200/1200 bytes; attack HTTP 500/480 bytes"
  }
}
```

That means `/agentic`, `/validate`, `/understand`, project reporting and future graph consumers can treat the web scanner as a third oracle beside sandbox execution and fuzzing, while still being honest that a live HTTP response is a point-in-time observation.

`web-session-context.json` is the application shape RAPTOR learned during the run: URLs, forms, parameters, API count, auth mode, cookie names, endpoint roles and recent request metadata. Secret values are not stored unless the operator explicitly opts into reveal mode for debugging.

`context-guard-report.json` records the context contract for the scan. It marks target HTTP content as untrusted, records same-origin scope enforcement, blocks off-scope URLs and target-supplied instructions, and makes it explicit that web evidence should not be treated as a replayable sandbox witness.

`web-evidence-ledger.json` is the operator-friendly proof view. For each
finding it keeps the baseline response, attack response, response diff, oracle
signal, affected parameters and any external validator result. It also stores a
structured replay hint, but makes it explicit that replaying a live target needs
fresh authorisation.

Every run also writes `research_landscape.json`. This is RAPTOR's explicit
view of the modern web-testing landscape, distilled from the PortSwigger Top
10 Web Hacking Techniques archive from 2006 through 2025. It maps recurring
research themes to current scanner coverage, target-specific signals, and
recommended follow-up assessments. The archive links are provenance links:
RAPTOR does not fetch PortSwigger content during a scan, so scan behaviour is
deterministic and not dependent on external site changes. The first version
tracks:

- Parser differentials, request smuggling, semantic ambiguity, and HTTP/2 or HTTP/3 downgrades
- Cache poisoning, cache deception, and framework cache chains
- SSRF visibility, redirect loops, metadata reachability, and non-HTTP backend pivots
- Unicode, charset conversion, and normalisation abuse
- Browser side channels, XS-Leaks, ETag length leaks, and timing oracles
- Blind SSTI, error-based code injection, and polyglot server-side probes
- ORM, search, join, and filtering data exposure
- OAuth, cookie tossing, SAML, and non-happy-path authentication chains
- Client-side parser stacks, mXSS, DOM sanitizers, and prototype pollution

The field `research_landscape.high_priority_themes` in `web_scan_report.json`
is target-aware. For example, a target with `redirect_uri`, `next`, and
`callback` parameters will push SSRF and OAuth chain analysis higher, while
Next.js/cache fingerprints push cache-chain assessment higher.

---

## Pipeline flags

| Flag | Effect |
|---|---|
| `--understand` | Runs `/understand --map` before Phase 6, builds an adversarial context map of the target, and uses it to prioritise parameters for fuzzing |
| `--validate` | Runs `/validate` on `needs_review` findings after Phase 6 to confirm exploitability and produce PoCs |
| `--approval-level passive\|active\|intrusive` | Highest live action risk allowed by the scope receipt. Defaults to `active` |
| `--approve-tool <id>` | Individually approve a tool that would otherwise be blocked by the approval level |
| `--validator nuclei` | Run an opt-in external second-opinion validator after RAPTOR's own findings |

`--validate` requires an interactive session and is blocked in CI/CD per
the Rule of Two: an agent with write access processing untrusted web
content needs a human in the loop. `--understand` builds its context map
non-interactively.

External validators are not used as refuters. A `nuclei` match adds another
piece of evidence; a `nuclei` no-match does not undo a live RAPTOR oracle that
already saw a payload land.

---

## Regression packs

The web scanner now has an offline regression harness:

```bash
python3 -m packages.web.benchmark \
  --manifest packages/web/benchmarks/lab-regression.example.json \
  --report-dir out/web-regression
```

The harness evaluates saved `web_scan_report.json` files against expected
finding types or check IDs. It does not hit live targets in CI. That keeps the
benchmark honest and makes it easy to see whether a scanner change genuinely
improved coverage or just made more noise.

---

## What makes it different

Most LLM-powered web scanners swap static payload lists for LLM-generated ones and stop there. The problem is they are still only looking at the application layer.

The most interesting web vulnerabilities are often not in the application. They are in the gap between the load balancer, the CDN, the reverse proxy, and the application behind them. Each hop in that chain is an independent HTTP parser with its own quirks. Host header injection, cache poisoning, and request smuggling all exist because front-end and back-end components interpret the same request differently. The passive check set here covers that infrastructure layer explicitly, following the research James Kettle has published at PortSwigger over the last several years.

The other thing most scanners do not handle is what happens when the target is adversarial. If an attacker controls the web content being scanned, they can try to manipulate the LLM doing the analysis. When this scanner's LLM analyses a response body, that content is treated as untrusted: the scanner tracks injection pattern hit rates and LLM nonce leakage across the run and records both in `defense-telemetry.json`. A high preflight hit rate means the target probably contains content designed to skew analysis results.

Findings from the web scanner go into the same schema as findings from static analysis and code review. They can be validated, have PoCs generated against them, and get merged with code findings in the project report. The scanner is one phase in a research workflow, not a tool that produces a report and expects you to do something useful with it.

---

## Extending the scanner

A new check is a single decorated class. Register it and it runs on every scan automatically.

```python
from packages.web.checks.base import Check, CheckCategory, CheckResult, registry

@registry.register(CheckCategory.HEADERS, "V14.4.9", "My new check")
class MyCheck(Check):
    def run(self, client, target_url, session=None, discovery=None):
        # probe the target
        return [self._result(
            passed=False,
            url=target_url,
            evidence="what was observed",
            detail="why it is a problem",
            recommendation="how to fix it",
            severity="medium",
        )]
```

For checks that only make sense with an authenticated session:

```python
@registry.register(CheckCategory.SESSION, "V3.x.x", "My auth check", requires_auth=True)
```

The check will only run in Phase 5 when a live session is present.

---

## Requirements

```
beautifulsoup4==4.14.3
playwright==1.58.0
requests==2.33.0
pyyaml==6.0.3
cryptography==46.0.3
```

Set `ANTHROPIC_API_KEY` (or equivalent) for LLM payload generation. Without it, Phase 6 uses static fallback payloads.

`uv pip install instructor` gives more reliable structured output from the LLM. Not required but worth having.
