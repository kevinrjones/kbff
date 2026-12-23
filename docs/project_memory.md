### Proxy Credential and Redirect Protection

- **Date completed:** 2026-12-23 17:29:11 GMT
- **What shipped:** The proxy now uses an isolated Ktor client over the supplied HTTP engine. It forwards an explicit request-header allowlist, sets one session bearer token, strips browser and identity headers, and does not follow redirects.
- **Key decision:** Client-level plugins and default request headers are not reused for proxy calls. Engine-level transport settings, including TLS, remain in effect.
- **Gotchas:** Proxy-specific custom headers are not forwarded unless the allowlist is changed. The proxy returns upstream redirect status without following the destination. Custom engines must not add credentials or follow redirects. Client plugins such as `HttpTimeout` do not carry over, so use engine-level timeout limits. The application owns and closes the supplied client. The HTTPS regression creates and removes a self-signed test key with the JDK `keytool`.
- **Test coverage:** Real CIO and Netty requests verify allowed and rejected headers, multiple caller Authorization values, injected client defaults and cookies, Connection-nominated headers, and same-host, cross-host, internal, and HTTPS-to-HTTP redirects.
- **Complexity:** `lizard` found a maximum cyclomatic complexity of 6 in the changed proxy route; no thresholds were exceeded, so no additional complexity refactor was needed.

### Proxy Path Boundary Protection

- **Date completed:** 2026-12-23 21:28:12 GMT
- **What shipped:** Proxy paths now use path-only route parameters. The proxy rejects unsafe path segments and encodes accepted segments separately. Query values stay separate from the path.
- **Key decision:** Reject dot segments, embedded slash or backslash characters, control characters, and residual percent encoding. This blocks ambiguous and double-encoded path syntax before an upstream can normalize it.
- **Gotchas:** Safe encoded characters, such as a space, are accepted after route decoding and encoded again for the upstream. Query parameters named `proxy`, including repeated values, remain query data.
- **Test coverage:** Real HTTP upstream tests cover query/path collisions, repeated query values, normalized traversal, encoded dot segments, encoded separators, double-encoded segments, and valid encoded path data.
- **Complexity:** `lizard` reported maximum cyclomatic complexity 7 in the changed route and no threshold violations or warnings; no complexity refactor was needed.