### Security Plans: Live Action Guide (HITL)

Status: **open**.  
Last updated: `2026-12-28`.

This is a **live checklist** containing **only the remaining work you still need to do** across `SECURITY-PLAN-2.md`, `SECURITY-PLAN-3.md`, `SECURITY-PLAN-4.md`, and `SECURITY-PLAN-5.md`. Delete each task from this file as you complete it. Task numbers (`Task 1`, `Task 4`–`Task 12`) are kept stable so cross-references in the source security plans remain valid.

---

### Safety Rules (Read Before You Start)

1. Run all tests against a **private test deployment** only. Do not run these checks against production users or production accounts.
2. Use fake test accounts, fake API data, and a test Identity Provider (IdP) realm or tenant.
3. Never paste real cookies, session IDs, CSRF tokens, authorization codes, or JWTs into logs, screenshots, Git commits, or tickets. Record **cookie names and attributes only** (for example: `__Host-BFF_SESSION; Path=/; Secure; HttpOnly; SameSite=Lax`).
4. Check a box in `SECURITY-PLAN-2.md`, `SECURITY-PLAN-3.md`, `SECURITY-PLAN-4.md`, or `SECURITY-PLAN-5.md` only after you complete its exact steps and record the evidence.
5. If a deployment component does not exist in your environment (for example, you do not use a CDN/shared cache, or you run a single process), write **`Not applicable` or `Not tested`** in your evidence log. Do not mark an unrun test as passed.

---

### Remaining Work — Your 3-Track Roadmap

Complete these tracks in order:

- **Track 1 — In GitHub (`kbff` repo):**
  - **Task 1:** Push your branch and verify the GitHub Actions `build` and `release` workflow runs — *Plan 3 WS 18 L5*.
- **Track 2 — In IntelliJ IDEA (your consuming Ktor host application):**
  - **Task 4:** Scan your consuming app's runtime dependencies and Logback/Janino setup — *Plan 4 WS 11, Plan 5 WS 15, Plan 2 Gate*.
  - **Task 5:** Choose your session-store topology (single instance vs. shared Redis/SQL adapter) and test multi-instance refresh, delayed writes, and callback/logout races — *Plan 4 WS 1, 6, 7; Plan 5 WS 1, 6*.
  - **Task 6:** Configure and test TLS trust (CA + hostname verification) on your Ktor `HttpClient` engine + JWKS — *Plan 4 WS 14; Plan 5 WS 10*.
  - **Task 7:** Audit host routes, CSRF enforcement, safe methods (`GET`/`HEAD`/`OPTIONS`), UserInfo role removal, and upstream authorization — *Plan 4 WS 4, 12; Plan 5 WS 5; Plan 2 WS 17*.
  - **Task 8:** Configure reverse-proxy edge rate limiting on `/bff/login`, calculate upload heap budget, and load-test uploads + login flood — *Plan 4 WS 10, 13; Plan 5 WS 15*.
- **Track 3 — In Your Web Browser & Deployed Test Environment:**
  - **Task 9:** Check `__Host-BFF_SESSION` attributes, old `BFF_SESSION` migration, and sibling-domain cookie injection in Browser DevTools — *Plan 4 WS 3; Plan 5 WS 15*.
  - **Task 10:** Check active content isolation (HTML/SVG/XML/XSL/multipart), redirect boundaries, final security headers, and shared-cache isolation in Browser DevTools — *Plan 4 WS 2, 8; Plan 5 WS 4, 15; Plan 2 WS 7, 14*.
  - **Task 11:** Verify live Identity Provider JWKS key rotation, logout token revocation policy, and secret scrubbing in URLs/logs — *Plan 5 WS 11, 15; Plan 3/4/5 Release Gates*.
  - **Task 12:** Record evidence, document any accepted exceptions, and check off the remaining boxes in `SECURITY-PLAN-2.md`, `SECURITY-PLAN-3.md`, `SECURITY-PLAN-4.md`, and `SECURITY-PLAN-5.md`.

---

### Track 1: In GitHub (`kbff` Repository)

#### Task 1: Verify the CI Release Workflow on GitHub (Plan 3 — WS 18 L5)

**Steps in your Terminal & Web Browser (GitHub):**

1. Push your branch to GitHub (do **not** push a `v*` tag to the public repo until tested).
2. Open your repository in the browser (`https://github.com/kevinrjones/kbff`), click the **Actions** tab, select **Build and Test**, and verify the workflow syntax parses and the `build` job passes green.
3. To test the `release` job safely without publishing to Maven Central:
   - Push the branch and a test tag (for example `v0.0.0-test1`) to a **private fork/copy** of the repo that does **not** have `MAVEN_CENTRAL_*` secrets configured (or temporarily replace the publish command with `./gradlew check publishToMavenLocal` on a test branch in a private repo).
   - In GitHub **Actions**, open the completed run, inspect the `release` job logs, verify the exact `github.sha`, `./gradlew check` execution, and built JAR list, and copy the workflow run URL into your evidence log.
4. Once verified, check off the remaining open boxes in `docs/SECURITY-PLAN-3.md` (Workstream 18 L5, Milestone 3, and L5 traceability).

---

### Track 2: In IntelliJ IDEA (Your Consuming Ktor Host Application)

Open your **consuming Ktor application** (the server project that imports `com.knowledgespike:kbff`) in IntelliJ IDEA for Tasks 4–8.

#### Task 4: Inspect Consuming App Dependencies & Logback/Janino (Plan 4 WS 11, Plan 5 WS 15)

**Step-by-step in IntelliJ IDEA Terminal (`⌥F12`) inside your consuming app:**

1. Print the resolved runtime classpath of your deployable module (replace `:app:` with your module name, or omit `:app:` for a single-module project):
   ```bash
   ./gradlew :app:dependencies --configuration runtimeClasspath > runtime-deps.txt
   ./gradlew :app:dependencyInsight --configuration runtimeClasspath --dependency logback
   ./gradlew :app:dependencyInsight --configuration runtimeClasspath --dependency janino
   ```
2. Check the output:
   - **Logback:** Confirm resolved `logback-classic` and `logback-core` are **`1.6.10` or newer** (fixes CVE-2026-9828, CVE-2026-13006, CVE-2026-19880).
   - **Janino:** Confirm `org.codehaus.janino` is **not present** on `runtimeClasspath`. If it is present, remove `<if>` conditional logic from `logback.xml` and exclude Janino.
   - **Ktor & Netty:** Confirm Ktor is `3.6.3`+ and Netty is `4.2.22.Final`+ (or newer patched releases).
3. Run your organization's vulnerability scanner against the consuming app (for example, OWASP Dependency-Check, Trivy, Snyk, or GitHub Dependabot):
   ```bash
   # Example with Trivy (if installed via Homebrew: brew install trivy)
   trivy fs --scanners vuln .
   ```
4. **Pass:** Zero unaddressed Critical/High advisories on `runtimeClasspath`. Record the scan date, tool version, resolved Logback/Ktor/Netty versions, and Janino status. Delete `runtime-deps.txt` when done.

---

#### Task 5: Verify Session Storage Topology, Refresh, Delayed Writes & Races (Plan 4 WS 1, 6, 7; Plan 5 WS 1, 6)

**Important reality check:** `kbff` supplies **only** `InMemoryKbffSessionStorage` (single-process memory, lost on restart). Its `LoginBindingCoordinator` and default `loginTransactionStorage` are also process-local.

**Step 1 — Decide your deployment topology (write this down in your evidence log):**

- **Topology A — Single Ktor process (local dev / single-node app where losing sessions on restart is acceptable):**
  1. In your Ktor `Application.module()`, confirm you create **one** `val sessionStorage = InMemoryKbffSessionStorage()` instance and pass that **exact same variable** to both `cookie<KbffSession>("__Host-BFF_SESSION", sessionStorage)` and `kbffAuthRoutes(oidcService, kbffConfig, sessionStorage = sessionStorage)`.
  2. Document explicitly: *"Single-instance deployment; multi-instance and restart-durable session storage are not supported by `InMemoryKbffSessionStorage`."*
  3. Skip the Topology B tests below and mark multi-instance items **`Not applicable (single-instance deployment)`** (do not falsely mark multi-instance support as passed).

- **Topology B — Multiple Ktor processes or restart-durable production deployment:**
  1. Build a concrete shared adapter class (for example `RedisKbffSessionStorage` or `PostgresKbffSessionStorage`) implementing `KbffRefreshSessionStorage`.
  2. Your adapter **must** guarantee atomicity (e.g., Redis Lua scripts or SQL `SELECT ... FOR UPDATE` / `WHERE generation = ? AND claim_id = ?`):
     - `consume(id)`: atomic read-and-delete (for `loginTransactionStorage`).
     - `write(id, value)`: reject writes for any recently revoked ID (tombstone key with TTL >= max in-flight request duration).
     - `claimRefresh` / `commitRefresh` / `invalidateRefresh` / `invalidateClaimedSession`: atomic CAS on `generation` + `refreshGeneration` + `claimId`.
  3. Pass your shared adapter to **all three** places: `cookie<KbffSession>(...)`, `kbffAuthRoutes(sessionStorage = ...)`, and `kbffAuthRoutes(loginTransactionStorage = ...)`.
  4. **Critical note on `LoginBindingCoordinator`:** Because `LoginBindingCoordinator` inside `kbffAuthRoutes` is currently process-local, configure **session affinity (sticky sessions)** on your load balancer for `/bff/login`, `/signin-oidc`, and `/bff/logout` so a browser hits the same instance during a login/logout flow (and document that a process restart clears in-flight login-binding state).

**Step 2 — Run the deterministic race tests in IntelliJ IDEA (for your real store / deployment):**

1. **Test 5A — Delayed write after logout (Topology B — external/production store):**
   - Write an integration test against your real Redis/SQL store adapter (wrapped to pause `write()` on a `CompletableDeferred` gate).
   - Start a route that calls `call.sessions.set(...)`, pause it right before `storage.write()` completes.
   - Send `POST /bff/logout` with the valid session cookie + `X-CSRF` header -> verify `200 OK`.
   - Release the paused write, then send `GET /bff/user` with the old cookie.
   - **Pass:** `GET /bff/user` returns `401 Unauthorized`.
2. **Test 5B — Two instances + rotating single-use refresh token (Topology B only):**
   - Start two Ktor server instances pointed at the same Redis/SQL store and a mock/test OIDC provider that rejects any refresh token used twice (`R1 -> R2`).
   - Fire 2 simultaneous proxy requests (one to Instance 1, one to Instance 2) for the same session with an expiring access token.
   - **Pass:** The OIDC token endpoint receives **exactly 1** refresh request for `R1`, both instances read the committed `R2` session, and neither overwrites `R2` with `R1`.
3. **Test 5C — Uncertain refresh outcome (provider timeout / lost response):**
   - Configure the test OIDC provider to accept `R1`, rotate it to `R2`, and then drop the TCP connection or exceed the timeout.
   - **Pass:** KBFF does **not** retry `R1`; it invalidates the local session and returns `401` so the user logs in cleanly.
4. **Test 5D — Real delayed HTTP callback response (31-second hold):**
   - Use two separate `curl` cookie jars (`jar-login.txt` and `jar-logout.txt`) and a local test proxy (e.g., mitmproxy, Charles, or a small Ktor test proxy) that delays forwarding the **completed** `/signin-oidc` response from Ktor to the client by **31 seconds**:
     1. Log in normally with `curl`, save cookies to `jar-login.txt`, and fetch `CSRF` from `GET /bff/user`.
     2. Copy `jar-login.txt` to `jar-logout.txt`.
     3. Start a new login (`GET /bff/login` -> IdP -> `/signin-oidc`) using `jar-login.txt`. Copy the updated `__Host-KBFF_LOGIN_BINDING` and `__Host-KBFF_BROWSER_GENERATION` cookies into `jar-logout.txt` **before** `/signin-oidc` finishes.
     4. Wait until Ktor finishes processing `/signin-oidc` and the test proxy is holding the `302` response (confirm in Ktor logs that the new session was written).
     5. Wait 31 seconds, then while the response is still held, run from `jar-logout.txt`:
        ```bash
        curl -i -k -X POST https://<test-host>/bff/logout \
          -b jar-logout.txt \
          -H "X-CSRF: <saved-csrf-token>" \
          -H "Accept: application/json"
        ```
     6. Release the held `/signin-oidc` response so `jar-login.txt` receives the new session cookie.
     7. Test **both** jars on `/bff/user`:
        ```bash
        curl -i -k https://<test-host>/bff/user -b jar-login.txt
        curl -i -k https://<test-host>/bff/user -b jar-logout.txt
        ```
   - **Pass:** Both commands return `401 Unauthorized`. Neither cookie authenticates.
5. **Test 5E — Revocation store failure during logout (Topology B — external/production store):**
   - Wrap your real store adapter in a test harness that throws an exception on one `invalidate()` call.
   - Send `POST /bff/logout`.
   - **Pass:** KBFF returns `500` (does **not** return `200 OK` pretending logout succeeded).

---

#### Task 6: Configure and Test Consistent TLS Trust on All OIDC Endpoints (Plan 4 WS 14; Plan 5 WS 10)

**Why this is open:** Setting `oidc { sslCertificatePath = "/path/to/ca.pem" }` configures TLS **only** for KBFF's separate JWKS connection (`HttpsURLConnection`). It does **not** configure the Ktor `HttpClient` engine you pass into `OidcService(kbffConfig, httpClient)` for discovery, token, PAR, and UserInfo.

**Step-by-step in IntelliJ IDEA (in your consuming app):**

1. Open the file where you construct the `HttpClient` passed into `OidcService`.
2. **Recommended engine choice:** Prefer the **Java** (`ktor-client-java`) or **Apache5 / OkHttp** Ktor client engine over `CIO` when connecting to HTTPS endpoints with custom CAs, because `CIO`'s custom `X509TrustManager` does **not** perform automatic hostname verification unless you explicitly verify SANs/hostname yourself.
3. Verify you have **no** trust-all `TrustManager` (`{ _, _ -> }`) and **no** permissive `HostnameVerifier` (`{ _, _ -> true }`).
4. If your IdP uses a private/internal CA:
   - Load the private CA into the JVM truststore (via `-Djavax.net.ssl.trustStore=...`) **or** into an explicit `SSLContext` + `X509ExtendedTrustManager` with `SSLParameters.endpointIdentificationAlgorithm = "HTTPS"` on your `HttpClient` engine, **and** pass the same CA PEM path to `oidc { sslCertificatePath = ... }` for JWKS.
5. Run the **3-case TLS test matrix** against a local HTTPS test server (or copy the `withPrivateCaServer` fixture from `OidcServiceTest.kt` into your consuming app's test suite) using your **exact production `HttpClient` engine**:
   - **Case 1 (Trusted CA + matching hostname):** Call discovery, token, PAR, UserInfo, and JWKS -> **Pass:** all succeed.
   - **Case 2 (Untrusted self-signed CA):** Call discovery, token, PAR, UserInfo, and JWKS -> **Pass:** all fail TLS handshake before sending credentials/tokens.
   - **Case 3 (Trusted CA + wrong hostname, e.g., cert for `other.example.test` served on `localhost`):** Call discovery, token, PAR, UserInfo, and JWKS -> **Pass:** all fail with `SSLHandshakeException` / hostname mismatch error.
6. Record your engine name (e.g., `OkHttp` / `Java` / `CIO`), truststore setup, and results for all 3 cases across all 5 endpoints.

---

#### Task 7: Audit Host Routes, CSRF, Safe Methods, UserInfo Roles & Authorization (Plan 4 WS 4, 12; Plan 5 WS 5; Plan 2 WS 17)

**Step-by-step in IntelliJ IDEA & Terminal:**

1. **Create a route inventory table** (in your release notes or ticket) listing every Ktor route in your consuming app that accepts a browser session cookie:
   - Path & HTTP method (include `/bff/logout`, every `proxy { endpoint(...) }`, and every custom `authenticate("kbff-auth")` or non-KBFF route).
   - Does it mutate state? (`Yes` / `No`)
   - Which authentication provider protects it?
   - Who is authorized to access it?
2. **Verify CSRF wiring in `Application.module()`:**
   - If you use `kbffAuthRoutes(...)`, the KBFF CSRF guard is installed automatically.
   - If you use `kbffOidc(...)` **without** `kbffAuthRoutes(...)`, confirm you explicitly call `installKbffCsrfProtection(kbffConfig)` and pass `security = kbffConfig.security` into `kbffOidc("kbff-auth") { ... }`.
   - If you also use non-KBFF session cookies in the same Ktor app, confirm those routes have their own CSRF protection.
3. **Test every unsafe (state-changing) route with `curl`:**
   Log in, grab your session cookie and `csrfToken` from `GET /bff/user`, then run 3 requests against a test state-changing endpoint (e.g., `POST /api/test-counter` and a host-defined `POST /local-action`):
   ```bash
   # 1) Missing CSRF header -> MUST return 403 and NOT change state
   curl -i -k -X POST https://<test-host>/api/test-counter -b jar.txt

   # 2) Wrong CSRF header -> MUST return 403 and NOT change state
   curl -i -k -X POST https://<test-host>/api/test-counter -b jar.txt -H "X-CSRF: wrong-value"

   # 3) Valid CSRF header -> MUST return 200/201 and change only the authorized test record
   curl -i -k -X POST https://<test-host>/api/test-counter -b jar.txt -H "X-CSRF: <valid-csrf>"
   ```
   - **Pass:** Requests 1 and 2 return `403 Forbidden` with zero side effects; Request 3 succeeds.
4. **Verify safe methods (`GET`, `HEAD`, and `OPTIONS` if enabled) & denied methods (`TRACE`, `CONNECT`):**
   - Inspect every `proxy { endpoint(...) }` in your config. Confirm no `GET`, `HEAD`, or `OPTIONS` upstream handler modifies data.
   - Send denied methods through your **actual reverse proxy/ingress**:
     ```bash
     curl -i -k -X TRACE https://<test-host>/api/items -b jar.txt -H "X-CSRF: <valid-csrf>"
     ```
   - **Pass:** Returns `405 Method Not Allowed` (or blocked at ingress) and the upstream API receives **0 requests**.
5. **Verify downstream resource authorization (IDOR / multi-tenant check):**
   - Create two test accounts: `user-a` and `user-b`.
   - Using `user-a`'s cookie jar, request a resource owned by `user-b` through your proxy route (`GET /api/orders/<user-b-order-id>`).
   - **Pass:** The downstream API rejects the request with `403 Forbidden` or `404 Not Found`.
6. **Verify UserInfo role removal (only if your host app checks roles from UserInfo claims):**
   - Log in as a test user with role `admin` and confirm your admin route returns `200 OK`.
   - In your test IdP admin console (browser), remove the `admin` role from that user.
   - Wait for token expiry (or use a short-lived test access token, e.g., 60s) and call the route so KBFF refreshes the token.
   - **Pass:** The admin route now denies access (`403` or `401` if your IdP does not return a replacement `id_token` on refresh).

---

#### Task 8: Edge Rate Limiting on `/bff/login`, Upload Heap Budget & Load Test (Plan 4 WS 10, 13; Plan 5 WS 15)

**Step 1 — Configure `ForwardedHeaders` + Reverse Proxy Rate Limit:**

1. In your Ktor `Application.module()`, if Ktor sits behind Nginx / Envoy / ALB / Cloudflare, install Ktor's `XForwardedHeaders` (or `ForwardedHeaders`) plugin and restrict it to trust **only** your known reverse-proxy IP/CIDR (or pass a custom `loginClientKeyResolver` to `kbffAuthRoutes`).
2. On your **reverse proxy / ingress / WAF**, add a per-client-IP rate limit on `GET /bff/login` (for example, in Nginx: `limit_req_zone $binary_remote_addr zone=bff_login:10m rate=10r/m;` and `limit_req zone=bff_login burst=5 nodelay;` on `location = /bff/login`).
3. Verify with two test clients (two distinct source IPs or two distinct `X-Forwarded-For` values from your trusted proxy):
   - Client A sends 20 `GET /bff/login` requests in 5 seconds -> gets `429 Too Many Requests`.
   - Client B simultaneously sends 1 `GET /bff/login` -> **Pass:** Client B gets `302 Found` to the IdP and can log in normally. After 60 seconds, Client A recovers without manual cleanup.

**Step 2 — Calculate your Upload Heap Budget:**

4. Use this formula before choosing `proxy { maxRequestBytes = ...; maxConcurrentRequests = ... }`:
   ```text
   Minimum Upload Heap Budget = maxRequestBytes × maxConcurrentRequests × 2
   ```
   - Example with defaults (`1 MiB × 100 × 2`): **200 MiB** reserved just for buffered uploads, on top of your app's baseline heap + safety margin.
   - If your container JVM heap (`-Xmx`) is 512 MiB, lower `maxConcurrentRequests` (e.g., `25`) or `maxRequestBytes` (e.g., `512 * 1024`) so uploads never exceed ~25–30% of `-Xmx`.
   - Also review `maxConcurrentRequestsPerSession` (default `10`) so one user cannot exhaust global slots.

**Step 3 — Run the deployed host upload & heap load test (Terminal):**

5. Against your deployed test server and reverse proxy, generate two temporary test files:
   ```bash
   dd if=/dev/zero of=/tmp/exact.bin bs=1024 count=1024      # 1 MiB (at default limit)
   dd if=/dev/zero of=/tmp/over.bin  bs=1024 count=1100      # 1.1 MiB (over default limit)
   ```
6. Send all three requests against a test upload proxy endpoint:
   ```bash
   # 1) Exact limit -> should succeed (200/201)
   curl -i -k -X POST https://<test-host>/api/upload -b jar.txt -H "X-CSRF: <csrf>" --data-binary @/tmp/exact.bin

   # 2) Over limit with Content-Length -> MUST return 413 and upstream receives 0 bytes
   curl -i -k -X POST https://<test-host>/api/upload -b jar.txt -H "X-CSRF: <csrf>" --data-binary @/tmp/over.bin

   # 3) Over limit with chunked Transfer-Encoding -> MUST return 413 and upstream receives 0 bytes
   curl -i -k -X POST https://<test-host>/api/upload -b jar.txt -H "X-CSRF: <csrf>" \
     -H "Transfer-Encoding: chunked" --data-binary @/tmp/over.bin
   ```
7. Fire 10 concurrent near-limit uploads (e.g., using `xargs -P 10`) while monitoring JVM heap (`jcmd <pid> GC.heap_info` or IntelliJ Profiler / metrics), then send a small `GET /api/ping`.
   - **Pass:** Oversized uploads return `413` with 0 bytes reaching upstream, peak heap stays within budget, and the follow-up `GET /api/ping` succeeds (`200 OK`, proving concurrency permits were released).
8. Clean up temporary files: `rm -f /tmp/exact.bin /tmp/over.bin`.

---

### Track 3: In Your Web Browser & Deployed Test Environment

Run Tasks 9–10 in **every browser you support** (at minimum **Chrome**, **Safari**, and **Firefox**; plus **Edge** if supported).

#### Task 9: Verify `__Host-BFF_SESSION` Cookie & Sibling-Domain Injection in Browser DevTools (Plan 4 WS 3; Plan 5 WS 15)

**Part A — Inspect the live session cookie in Chrome/Firefox/Safari:**

1. Open a fresh **Incognito / Private** browser window.
2. Open **Developer Tools**:
   - macOS: `⌥⌘I` (Chrome/Firefox/Edge) or `⌥⌘I` after enabling Develop menu (Safari).
   - Windows/Linux: `F12` or `Ctrl+Shift+I`.
3. Click the **Network** tab and check **Preserve log** and **Disable cache**.
4. Navigate to `https://<your-test-host>/bff/login` and complete login with your test account.
5. In the **Network** list, click the `GET /signin-oidc?...` request and open the **Headers** -> **Response Headers** section.
6. Find the `Set-Cookie` header for `__Host-BFF_SESSION` and verify **all 6 attributes**:
   - Name is exactly `__Host-BFF_SESSION` (starts with `__Host-`).
   - `Path=/` is present.
   - `Secure` is present.
   - `HttpOnly` is present.
   - `SameSite=Lax` (or `Strict`) is present.
   - `Domain=...` is **absent** (must NOT be present!).
7. Also check the `Cache-Control` response header on both `GET /bff/login` and `GET /signin-oidc`:
   - **Pass:** Both include `no-store`.
8. Click the **Console** tab in DevTools and type:
   ```javascript
   document.cookie
   ```
   - **Pass:** `__Host-BFF_SESSION` does **not** appear in the output (confirms `HttpOnly`).
9. **Test old `BFF_SESSION` rejection & migration:**
   - In DevTools -> **Application** (Chrome) / **Storage** (Firefox) -> **Cookies** -> `https://<your-test-host>`:
     1. Delete `__Host-BFF_SESSION`.
     2. Manually add a cookie named `BFF_SESSION` with any value (or a previously valid ID).
     3. Refresh `https://<your-test-host>/bff/user`.
   - **Pass:** Returns `401 Unauthorized` (`BFF_SESSION` is ignored). If you are migrating existing users from `BFF_SESSION`, confirm your migration middleware sends `Set-Cookie: BFF_SESSION=; Path=/; Max-Age=0` with the original path/domain attributes.

**Part B — Test sibling-domain cookie injection (Plan 4 WS 3):**

10. Set up a test sibling subdomain sharing your parent domain (for example, victim app at `https://app.test.example.com`, sibling attacker host at `https://evil.test.example.com`).
11. From `https://evil.test.example.com` DevTools Console, try to plant a parent-domain session cookie:
    ```javascript
    document.cookie = "__Host-BFF_SESSION=attacker-session-id; Domain=.test.example.com; Path=/; Secure";
    ```
12. Check `document.cookie` and DevTools **Application -> Cookies** on both `evil.test.example.com` and `app.test.example.com`:
    - **Pass:** The browser **silently rejects** the cookie (RFC 6265bis forbids `Domain` on `__Host-` cookies).
    - Navigate to `https://app.test.example.com/bff/user` both when logged out and when logged in as Victim -> **Pass:** Victim never sees Attacker's account.
13. **Defense-in-depth duplicate-cookie check (curl):**
    Send two `__Host-BFF_SESSION` cookies in both orders (`attacker; victim` and `victim; attacker`) using `curl` against `https://<test-host>/bff/user`:
    ```bash
    curl -i -k https://<test-host>/bff/user \
      -H "Cookie: __Host-BFF_SESSION=<attacker-id>; __Host-BFF_SESSION=<victim-id>"
    ```
    - Record which session Ktor selects and note whether your reverse proxy/WAF blocks duplicate `__Host-BFF_SESSION` cookies (recommended defense in depth at ingress).

---

#### Task 10: Verify Active Content Isolation, Redirects, Final Headers & Cache in Browser (Plan 4 WS 2, 8; Plan 5 WS 4, 15; Plan 2 WS 7, 14)

**Part A — Active content isolation (HTML, SVG, XML, XSL, multipart):**

1. On your test upstream API, expose temporary test endpoints (under a proxied path, e.g., `/api/test-content/...`) that return:
   - `text/html`: `<html><body><script>document.title="XSS_EXECUTED"; alert("XSS")</script></body></html>`
   - `application/xhtml+xml`: XHTML with `<script xmlns="http://www.w3.org/1999/xhtml">alert("XSS")</script>`
   - `image/svg+xml`: `<svg xmlns="http://www.w3.org/2000/svg" onload="alert('XSS')"/>`
   - `application/xml` and `text/xml`: XML embedding an `<svg xmlns="http://www.w3.org/2000/svg" onload="alert('XSS')"/>`
   - `application/xslt+xml`: XSL stylesheet with embedded script
   - `multipart/x-mixed-replace; boundary=frame`: containing a `text/html` part with `<script>alert("XSS")</script>`
   - Unknown MIME type (`application/x-unknown-test`) and safe types (`application/json`, `text/plain`, `image/png`)
2. **Control check first:** Open the `text/html` test file directly on a local non-BFF test URL and confirm the alert/marker actually triggers (proves your test payload works).
3. Now log in to your deployed test BFF in **Chrome**, **Safari**, and **Firefox**, open DevTools (**Network** + **Console** tabs), and navigate directly to each `/api/test-content/...` URL through your **actual public BFF URL and reverse proxy**.
4. For every active/unknown type (HTML, XHTML, SVG, XML, XSL, multipart, unknown), verify in DevTools:
   - **Browser behavior:** The browser **downloads the file** (does not render inline) and **no alert/script executes** in the BFF origin.
   - **Response Headers:**
     - `Content-Type: application/octet-stream`
     - `Content-Disposition: attachment`
     - `Content-Security-Policy` includes `default-src 'none'; sandbox`
     - `X-Content-Type-Options: nosniff`
     - `Cache-Control: no-store`
5. For safe types (`application/json`, `text/plain`, `image/png`), confirm they still render normally inline with `Cache-Control: no-store`.

**Part B — Upstream redirect boundary checks:**

6. On your test upstream API, return `302 Found` responses (one at a time) with these `Location` headers:
   - Safe control inside base path: `/api/v1/items/123` -> **Pass:** Browser follows rewritten `/api/items/123`.
   - Outside proxy prefix: `/admin/secrets` -> **Pass:** `Location` stripped (browser does not navigate to `/admin/secrets`).
   - External URL: `https://example.com/` -> **Pass:** `Location` stripped.
   - Slash-backslash trick: `/\example.com` -> **Pass:** `Location` stripped.
   - Dot segments & matrix traversal: `/api/v1/../admin`, `/api/v1/%2e%2e/admin`, `/api/v1/..;/admin` -> **Pass:** `Location` stripped.
   - Control character (`\r\n` or `\u0000`) -> **Pass:** `Location` stripped.
7. Send a `POST` with `X-CSRF` header and a test body to a proxied upstream endpoint that returns `307 Temporary Redirect` to another BFF route (e.g., `/local-sink`).
   - **Pass:** Browser/client receives **`502 Bad Gateway`**, and `/local-sink` receives **0 requests**.

**Part C — Final browser-facing security headers (Normal, Error, and Download responses):**

8. In DevTools **Network** tab, inspect the final headers received by the browser (after all Ktor plugins AND your reverse proxy) on:
   - A normal `200 OK` page / `/bff/user`
   - An error response (`401` on `/bff/user` logged out, `403` on bad CSRF, `404` on unknown path)
   - A proxied download response (from Part A)
9. Verify every response contains:
   - `Strict-Transport-Security` (HSTS — **Important:** if this is missing behind a TLS-terminating reverse proxy, install Ktor `XForwardedHeaders`/`ForwardedHeaders` OR set HSTS at the reverse proxy!)
   - `Content-Security-Policy` (no duplicate conflicting policy that weakens yours)
   - `X-Frame-Options: DENY` (or your configured policy)
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: strict-origin-when-cross-origin`
   - `Cache-Control: no-store` on `/bff/login`, `/signin-oidc`, `/bff/logout`, `/bff/user`, and all `/api/...` proxy responses.
10. Write down which component (Ktor vs. Reverse Proxy/CDN) is the designated **final header owner**.

**Part D — Shared cache / CDN isolation (only if a CDN or caching reverse proxy sits in front of Ktor):**

11. Open **two** separate Private/Incognito browser profiles (or two `curl` cookie jars): log in as **User A** in window 1 and **User B** in window 2.
12. Request `GET /bff/user` and a proxied endpoint whose upstream returns `Cache-Control: public, max-age=3600` in this order: User A -> User B -> User A -> User B.
13. Inspect the CDN/proxy cache header (e.g., `X-Cache`, `CF-Cache-Status`, `Age`) and response body:
    - **Pass:** Every response has `Cache-Control: no-store`, cache status is `BYPASS`/`MISS`/`DYNAMIC` (never `HIT`), User A sees only User A's data, and User B sees only User B's data.
    - If you do not have a shared cache/CDN, record **`No shared cache in deployment`** in your evidence log.

---

#### Task 11: Verify Live IdP Key Rotation, Logout Revocation & Log Scrubbing (Plan 5 WS 11, 15; Release Gates)

**Part A — Live IdP JWKS key rotation & cache window (Plan 5 WS 11):**

1. Log in to your test IdP Admin Console in the browser (Keycloak / Auth0 / Entra ID / Okta).
2. Trigger a signing key rotation (new `kid`), then log in as a test user through your deployed BFF.
   - **Pass:** Login succeeds (KBFF fetches the new JWKS key automatically).
3. If your IdP supports rotating key material under the same `kid`, test that as well.
4. Confirm with your IdP / Security owner whether KBFF's **5-minute JWKS cache TTL** (a revoked/removed signing key can remain cached for up to 5 minutes) meets your incident-response policy. Record their approval (or requirement to shorten the TTL).

**Part B — Logout token revocation decision (Plan 5 WS 15; Plan 3/4/5 Gates):**

5. Note that KBFF clears the local BFF session on `POST /bff/logout`, but **does not** call the IdP's RFC 7009 token revocation endpoint.
6. Check your IdP's access-token lifetime (e.g., 5 minutes vs. 1 hour).
7. Ask your security/application owner to approve that window in writing (recommended: keep access-token TTL short, e.g., 5–15 minutes) OR implement an IdP revocation call in your host app on logout.

**Part C — Synthetic secret scrubbing check (URLs & Logs):**

8. Perform a full test flow (Login -> Callback -> Proxy `GET` with harmless query -> Logout) using a recognizable **synthetic marker** (never a real secret) in a test user claim and test query parameter.
9. Search **all four** places for the marker, session IDs, tokens, and `id_token_hint`:
   - Browser address bar and Browser History (`⌘Y` in Chrome/Safari/Firefox)
   - Reverse proxy / ingress access logs
   - Ktor application logs
   - Downstream upstream API logs
10. **Pass:** No access token, refresh token, ID token, session ID, or CSRF token appears in any URL, browser history, or log file. Confirm your reverse proxy strips query strings from `/signin-oidc` and `/bff/logout` access logs.

---

#### Task 12: Record Evidence & Close the Source Plans

1. Fill out one row of the **Evidence Log Template** below for each completed task (Tasks 1 and 4–11).
2. For any accepted risk or non-applicable item (for example, single-instance topology, no shared cache, or 5-minute JWKS cache TTL), write an **Exception Entry** listing: *Risk, Impact, Mitigating Control, Owner, Approver, Date, Expiry Date*.
3. Open each source plan in IntelliJ IDEA and check off boxes whose exact criteria now have recorded evidence:
   - `docs/SECURITY-PLAN-2.md`
   - `docs/SECURITY-PLAN-3.md`
   - `docs/SECURITY-PLAN-4.md`
   - `docs/SECURITY-PLAN-5.md`
4. Remember: a **Milestone** or **Release Gate** checkbox stays unchecked (`[ ]`) until all of its child tasks have evidence or an approved exception.

---

### Master Checklist Map (Remaining Unchecked Items -> Exact Tasks)

| Source Plan | Remaining Unchecked Items | Task(s) Above | What Remains |
|---|---|---|---|
| **`SECURITY-PLAN-2.md`** | WS 7 shared cache, WS 14 deployed content, WS 17 safe methods, Release Gate | **Tasks 4, 5, 6, 7, 10, 12** | Deployed host/browser/cache checks and final gate sign-off. |
| **`SECURITY-PLAN-3.md`** | WS 18 L5 (`.github/workflows/build.yml` GitHub run), Milestone 3, Release Gate, L5 Traceability | **Tasks 1, 11, 12** | Verify `build` and `release` workflow runs on GitHub and record deployment assumptions. |
| **`SECURITY-PLAN-4.md`** | WS 1 (revocation races — shared store / login rotation barrier) | **Task 5** | Verify external/production store adapter (if multi-instance) and delayed-callback HTTP race. |
| **`SECURITY-PLAN-4.md`** | WS 2 (active XML in real browsers) | **Task 10** | Verify in Safari, Firefox, and Chrome through deployed host and reverse proxy. |
| **`SECURITY-PLAN-4.md`** | WS 3 (cookie isolation & sibling-domain injection) | **Task 9** | Verify `__Host-BFF_SESSION`, old-cookie migration, sibling-domain rejection, and duplicate-cookie ingress behavior. |
| **`SECURITY-PLAN-4.md`** | WS 4 (host UserInfo role removal test) | **Task 7** | Verify host authorization drops revoked IdP UserInfo roles on refresh. |
| **`SECURITY-PLAN-4.md`** | WS 6 (multi-instance refresh coordination) | **Task 5** | Build/test shared `KbffRefreshSessionStorage` adapter (or sign off single-instance scope). |
| **`SECURITY-PLAN-4.md`** | WS 7 (full HTTP callback/logout race & multi-instance) | **Task 5** | Run 31-second delayed-response HTTP test and configure sticky sessions if multi-instance. |
| **`SECURITY-PLAN-4.md`** | WS 8 (real-browser redirect validation) | **Task 10** | Test upstream `302` / `307` redirect boundaries in real browsers. |
| **`SECURITY-PLAN-4.md`** | WS 10 (deployed upload heap profiling & blocked-refresh load test) | **Task 8** | Size heap budget and profile concurrent uploads through deployed host + reverse proxy. |
| **`SECURITY-PLAN-4.md`** | WS 11 (consuming app Logback & Janino check) | **Task 4** | Verify consuming app `runtimeClasspath` has Logback `1.6.10+` and no Janino. |
| **`SECURITY-PLAN-4.md`** | WS 12 (production method allowlist & upstream authz) | **Task 7** | Verify denied methods at ingress and IDOR/tenant checks at upstream API. |
| **`SECURITY-PLAN-4.md`** | WS 13 (edge login rate limit & availability test) | **Task 8** | Configure reverse-proxy rate limit on `/bff/login` and test abusive vs. legitimate clients. |
| **`SECURITY-PLAN-4.md`** | WS 14 (consistent TLS trust across Ktor engine + JWKS) | **Task 6** | Run 3-case CA + hostname matrix on your consuming app's exact Ktor `HttpClient` engine. |
| **`SECURITY-PLAN-5.md`** | WS 1 (real delayed HTTP response, revocation error, cross-instance) | **Task 5** | Same as Plan 4 WS 1 & 7. |
| **`SECURITY-PLAN-5.md`** | WS 4 (deployed multi-browser content isolation) | **Task 10** | Same as Plan 4 WS 2. |
| **`SECURITY-PLAN-5.md`** | WS 5 (host-defined route CSRF & safe-method audit) | **Task 7** | Inventory host routes, test CSRF failures, and verify safe methods are read-only. |
| **`SECURITY-PLAN-5.md`** | WS 6 (shared refresh coordination) | **Task 5** | Same as Plan 4 WS 6. |
| **`SECURITY-PLAN-5.md`** | WS 10 (consistent OIDC TLS trust) | **Task 6** | Same as Plan 4 WS 14. |
| **`SECURITY-PLAN-5.md`** | WS 11 (deployed IdP JWKS rotation & cache TTL sign-off) | **Task 11** | Rotate keys on live test IdP and sign off 5-minute JWKS cache TTL. |
| **`SECURITY-PLAN-5.md`** | WS 15 (headers, store, cookies, heap budget, deps, logout/query review) | **Tasks 4–12** | Verify final deployed headers, store behavior, cookies, heap budget, deps, and log scrubbing. |

---

### Evidence Log Template (Copy & Fill Per Release)

```markdown
#### Release Security Verification Record
- **Date:** YYYY-MM-DD
- **Tester:** <Name>
- **KBFF Version / Git Commit:** <version / sha>
- **Consuming App & Version:** <app name & version>
- **Ktor Server Engine / Client Engine:** <e.g., Netty / Java or OkHttp>
- **Reverse Proxy / Ingress:** <e.g., Nginx 1.27 / AWS ALB>
- **Session Store & Topology:** <e.g., Single-process InMemory (dev) OR 3 instances + RedisKbffSessionStorage>
- **Identity Provider:** <e.g., Keycloak 26.x>
- **Browsers Tested:** <e.g., Chrome 1xx, Safari 18.x, Firefox 1xx>

| Task | Plan Reference | Result (PASS / FAIL / N/A) | Sanitized Evidence / Run Link / Notes |
|---|---|---|---|
| Task 1 (GitHub Actions CI/Release Verification) | Plan 3 WS 18 L5 | | |
| Task 4 (Consuming App Deps & Logback) | Plan 4 WS 11, Plan 5 WS 15 | | |
| Task 5 (Session Store & Races) | Plan 4 WS 1/6/7, Plan 5 WS 1/6 | | |
| Task 6 (OIDC TLS Matrix) | Plan 4 WS 14, Plan 5 WS 10 | | |
| Task 7 (CSRF, Methods, Roles, Authz) | Plan 4 WS 4/12, Plan 5 WS 5 | | |
| Task 8 (Edge Rate Limit & Upload Heap) | Plan 4 WS 10/13, Plan 5 WS 15 | | |
| Task 9 (Browser Cookies & Sibling Inject) | Plan 4 WS 3, Plan 5 WS 15 | | |
| Task 10 (Browser Content, Redirects, Headers, Cache) | Plan 4 WS 2/8, Plan 5 WS 4/15 | | |
| Task 11 (Live IdP JWKS, Logout, Logs) | Plan 5 WS 11/15, Gates | | |
```
