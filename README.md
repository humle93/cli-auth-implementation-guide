# CLI Authentication and Login: Implementation Guide

A practical guide for developers building `mycli login`-style authentication. It covers the OAuth 2.0 Device Authorization Grant, the loopback + PKCE alternative, JWT handling on the client, secure token storage, credential hygiene, and session management. Code samples are in Go (primary) and Python (secondary).

---

## Contents

1. [Architecture and Flow Selection](#1-architecture-and-flow-selection)
2. [OAuth 2.0 Device Flow](#2-oauth-20-device-flow)
3. [Alternative: Loopback Redirect with PKCE](#3-alternative-loopback-redirect-with-pkce)
4. [Working with JWTs on the Client](#4-working-with-jwts-on-the-client)
5. [Token Storage](#5-token-storage)
6. [Secure Credential Handling](#6-secure-credential-handling)
7. [Session Management](#7-session-management)
8. [Server-Side Requirements](#8-server-side-requirements)
9. [Testing Strategy](#9-testing-strategy)
10. [Security Checklist](#10-security-checklist)
11. [References](#11-references)

---

## 1. Architecture and Flow Selection

### The moving parts

```
┌──────────────┐  1. login                 ┌──────────────────────┐
│     CLI      │ ───────────────────────▶  │ Authorization Server │
│ (public      │  2. tokens                │  /device/code        │
│  client)     │ ◀───────────────────────  │  /token  /revoke     │
└──────┬───────┘                           │  /.well-known/...    │
       │ 3. Bearer access token            └──────────────────────┘
       ▼
┌──────────────┐        ┌──────────────────────────────┐
│ Resource API │        │ Credential store             │
└──────────────┘        │ OS keyring → file fallback   │
                        └──────────────────────────────┘
```

A CLI is a **public client**: it ships to users' machines and cannot keep a `client_secret` confidential. Never embed a secret in the binary; anything in the binary is extractable. Design your authorization server registration accordingly (public client, no secret, PKCE or device grant).

### Which flow to use

| Scenario | Recommended mechanism | Why |
|---|---|---|
| Interactive login, user is on a desktop with a browser | Authorization Code + PKCE with loopback redirect | Single machine, no code to type; [RFC 8252](https://datatracker.ietf.org/doc/rfc8252/) calls loopback the recommended choice for desktop apps |
| SSH sessions, containers, remote dev boxes, headless servers | Device Authorization Grant | User approves on any other device ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)) |
| CI/CD pipelines, cron jobs | Client credentials / workload identity federation, or a scoped token via env var | No human present |
| Power users who want static credentials | Personal access tokens, piped via stdin | Explicit, revocable, scoped |
| Username + password typed into the CLI | **Do not use** | [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) states the resource owner password credentials grant MUST NOT be used |

A good default UX is what tools like `gh` and `gcloud` do: try the browser flow, and fall back to (or offer `--device`) the device flow when no browser is available.

```go
func chooseFlow(opts LoginOptions) Flow {
    switch {
    case opts.WithToken:
        return StdinTokenFlow{}
    case opts.ForceDevice, isHeadless():
        return DeviceFlow{}
    default:
        return LoopbackPKCEFlow{}
    }
}

func isHeadless() bool {
    if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("CI") != "" {
        return true
    }
    if runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
        return true
    }
    return false
}
```

### Discover endpoints, don't hardcode them

[RFC 9700](https://www.rfc-editor.org/info/rfc9700/) recommends that authorization servers publish RFC 8414 metadata and that clients use it to configure themselves. Fetch `/.well-known/oauth-authorization-server` (or `/.well-known/openid-configuration`) once and cache it.

```go
type ServerMetadata struct {
    Issuer                      string `json:"issuer"`
    TokenEndpoint               string `json:"token_endpoint"`
    AuthorizationEndpoint       string `json:"authorization_endpoint"`
    DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
    RevocationEndpoint          string `json:"revocation_endpoint"`
    JWKSURI                     string `json:"jwks_uri"`
}

func Discover(ctx context.Context, c *http.Client, issuer string) (*ServerMetadata, error) {
    u := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
    req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
    resp, err := c.Do(req)
    if err != nil {
        return nil, fmt.Errorf("discovery: %w", err)
    }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        return nil, fmt.Errorf("discovery: unexpected status %d", resp.StatusCode)
    }
    var m ServerMetadata
    if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
        return nil, fmt.Errorf("discovery: decode: %w", err)
    }
    // Mix-up defence: the issuer in the document must match what we asked for.
    if strings.TrimSuffix(m.Issuer, "/") != strings.TrimSuffix(issuer, "/") {
        return nil, fmt.Errorf("discovery: issuer mismatch: got %q", m.Issuer)
    }
    return &m, nil
}
```

---

## 2. OAuth 2.0 Device Flow

### How it works

The device flow lets a client without a usable browser ask the user to review the request on a second device, such as a phone, while the client polls the token endpoint ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)).

```
 CLI                         Auth Server                    User's browser
  │ POST /device/code             │                              │
  │  client_id, scope             │                              │
  │──────────────────────────────▶│                              │
  │ device_code, user_code,       │                              │
  │ verification_uri, interval    │                              │
  │◀──────────────────────────────│                              │
  │                                                              │
  │ "Open https://example.com/device and enter WDJB-MJHT"        │
  │─────────────────────────────────────────────────────────────▶│
  │                               │   user logs in, enters code, │
  │                               │◀─────── approves ────────────│
  │ POST /token (poll every N s)  │                              │
  │  grant_type=urn:ietf:params:oauth:grant-type:device_code     │
  │──────────────────────────────▶│                              │
  │ authorization_pending ...     │                              │
  │◀──────────────────────────────│                              │
  │ access_token, refresh_token   │                              │
  │◀──────────────────────────────│                              │
```

### Protocol details you must get right

**Step 1: Device authorization request.** `POST` form-encoded to the device authorization endpoint with `client_id` and `scope`. The server returns a time-limited device verification code and user code ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)).

| Response field | Required | Notes |
|---|---|---|
| `device_code` | yes | Secret. Never display it or log it |
| `user_code` | yes | Short code shown to the user |
| `verification_uri` | yes | URL the user visits. Some providers historically used `verification_url`; tolerate both |
| `verification_uri_complete` | no | URL with the code embedded; ideal for QR codes and auto-open |
| `expires_in` | yes | Seconds until `device_code` expires |
| `interval` | no | Minimum polling interval in seconds; default 5 |

**Step 2: Poll the token endpoint** with `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`, and `client_id` ([RFC 8628](https://www.rfc-editor.org/info/rfc8628/)).

| Error code | Meaning | Client action |
|---|---|---|
| `authorization_pending` | User hasn't finished yet | Wait `interval`, poll again |
| `slow_down` | Polling too fast | Add 5 seconds to `interval` permanently, keep polling |
| `access_denied` | User declined | Stop, exit non-zero with a clear message |
| `expired_token` | `device_code` expired | Stop; tell user to run `login` again |
| anything else | Hard failure | Stop and surface `error_description` |

### Go implementation

```go
package auth

import (
    "context"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "net/http"
    "net/url"
    "strings"
    "time"
)

const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

type DeviceAuthResponse struct {
    DeviceCode              string `json:"device_code"`
    UserCode                string `json:"user_code"`
    VerificationURI         string `json:"verification_uri"`
    VerificationURL         string `json:"verification_url"` // legacy alias
    VerificationURIComplete string `json:"verification_uri_complete"`
    ExpiresIn               int    `json:"expires_in"`
    Interval                int    `json:"interval"`
}

func (d *DeviceAuthResponse) URI() string {
    if d.VerificationURI != "" {
        return d.VerificationURI
    }
    return d.VerificationURL
}

type TokenResponse struct {
    AccessToken  string `json:"access_token"`
    TokenType    string `json:"token_type"`
    RefreshToken string `json:"refresh_token,omitempty"`
    IDToken      string `json:"id_token,omitempty"`
    ExpiresIn    int    `json:"expires_in"`
    Scope        string `json:"scope,omitempty"`
}

type oauthError struct {
    Code        string `json:"error"`
    Description string `json:"error_description"`
}

func (e *oauthError) Error() string {
    if e.Description != "" {
        return e.Code + ": " + e.Description
    }
    return e.Code
}

var (
    ErrAccessDenied = errors.New("authorization was denied")
    ErrExpired      = errors.New("device code expired; run login again")
)

type DeviceFlowClient struct {
    HTTP     *http.Client
    Meta     *ServerMetadata
    ClientID string
    Scopes   []string
}

func (c *DeviceFlowClient) Start(ctx context.Context) (*DeviceAuthResponse, error) {
    form := url.Values{
        "client_id": {c.ClientID},
        "scope":     {strings.Join(c.Scopes, " ")},
    }
    var out DeviceAuthResponse
    if err := c.postForm(ctx, c.Meta.DeviceAuthorizationEndpoint, form, &out); err != nil {
        return nil, fmt.Errorf("device authorization: %w", err)
    }
    if out.DeviceCode == "" || out.UserCode == "" || out.URI() == "" {
        return nil, errors.New("device authorization: incomplete response")
    }
    if out.Interval <= 0 {
        out.Interval = 5 // RFC 8628 default
    }
    return &out, nil
}

// Poll blocks until the user approves, denies, the code expires, or ctx is cancelled.
func (c *DeviceFlowClient) Poll(ctx context.Context, d *DeviceAuthResponse) (*TokenResponse, error) {
    interval := time.Duration(d.Interval) * time.Second
    deadline := time.Now().Add(time.Duration(d.ExpiresIn) * time.Second)
    ctx, cancel := context.WithDeadline(ctx, deadline)
    defer cancel()

    form := url.Values{
        "grant_type":  {deviceGrantType},
        "device_code": {d.DeviceCode},
        "client_id":   {c.ClientID},
    }

    for {
        select {
        case <-ctx.Done():
            if errors.Is(ctx.Err(), context.DeadlineExceeded) {
                return nil, ErrExpired
            }
            return nil, ctx.Err()
        case <-time.After(interval):
        }

        var tok TokenResponse
        err := c.postForm(ctx, c.Meta.TokenEndpoint, form, &tok)
        if err == nil {
            return &tok, nil
        }

        var oe *oauthError
        if !errors.As(err, &oe) {
            // Network blip: back off a little and retry rather than failing the whole login.
            interval += 2 * time.Second
            continue
        }
        switch oe.Code {
        case "authorization_pending":
            // keep polling
        case "slow_down":
            interval += 5 * time.Second // RFC 8628 §3.5
        case "access_denied":
            return nil, ErrAccessDenied
        case "expired_token":
            return nil, ErrExpired
        default:
            return nil, oe
        }
    }
}

func (c *DeviceFlowClient) postForm(ctx context.Context, endpoint string, form url.Values, out any) error {
    req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
    if err != nil {
        return err
    }
    req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
    req.Header.Set("Accept", "application/json") // GitHub returns form-encoded without this

    resp, err := c.HTTP.Do(req)
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
    if err != nil {
        return err
    }
    if resp.StatusCode >= 400 {
        var oe oauthError
        if json.Unmarshal(body, &oe) == nil && oe.Code != "" {
            return &oe
        }
        return fmt.Errorf("http %d", resp.StatusCode)
    }
    // Some servers (e.g. GitHub) return 200 with an "error" field while pending.
    var maybeErr oauthError
    if json.Unmarshal(body, &maybeErr) == nil && maybeErr.Code != "" {
        return &maybeErr
    }
    return json.Unmarshal(body, out)
}
```

### The login command

```go
func runDeviceLogin(ctx context.Context, c *DeviceFlowClient, store TokenStore, profile string) error {
    ctx, stop := signal.NotifyContext(ctx, os.Interrupt) // Ctrl+C aborts polling cleanly
    defer stop()

    d, err := c.Start(ctx)
    if err != nil {
        return err
    }

    fmt.Fprintf(os.Stderr, "\n! First copy your one-time code: %s\n", d.UserCode)
    fmt.Fprintf(os.Stderr, "  Then open: %s\n", d.URI())
    if d.VerificationURIComplete != "" && !isHeadless() {
        _ = openBrowser(d.VerificationURIComplete) // best effort, never fatal
    }
    fmt.Fprintf(os.Stderr, "  Waiting for approval (expires in %d min)...\n",
        d.ExpiresIn/60)

    tok, err := c.Poll(ctx, d)
    if err != nil {
        return err
    }

    sess := NewSession(tok, time.Now())
    if err := store.Save(profile, sess); err != nil {
        return fmt.Errorf("login succeeded but saving credentials failed: %w", err)
    }
    fmt.Fprintf(os.Stderr, "✓ Logged in as %s\n", sess.Subject)
    return nil
}
```

UX notes:

- Write prompts to **stderr** so `stdout` stays clean for scripts.
- Show the user code prominently and before opening the browser, so the user can compare it with what the browser shows.
- Offer a QR code of `verification_uri_complete` for phone approval (for example `github.com/mdp/qrterminal` in Go).
- Handle Ctrl+C. A dangling poll loop is a common bug.
- Return distinct exit codes for denied (e.g. 2), expired (e.g. 3), and network errors (e.g. 1) so wrappers can react.

### Python implementation

```python
import time
import requests

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


class DeviceFlowError(Exception):
    pass


def device_login(meta: dict, client_id: str, scopes: list[str], session: requests.Session) -> dict:
    r = session.post(
        meta["device_authorization_endpoint"],
        data={"client_id": client_id, "scope": " ".join(scopes)},
        headers={"Accept": "application/json"},
        timeout=15,
    )
    r.raise_for_status()
    d = r.json()

    uri = d.get("verification_uri") or d.get("verification_url")
    interval = int(d.get("interval", 5))
    deadline = time.monotonic() + int(d["expires_in"])

    print(f"\n! Enter code {d['user_code']} at {uri}", file=sys.stderr)

    while time.monotonic() < deadline:
        time.sleep(interval)
        try:
            t = session.post(
                meta["token_endpoint"],
                data={
                    "grant_type": DEVICE_GRANT,
                    "device_code": d["device_code"],
                    "client_id": client_id,
                },
                headers={"Accept": "application/json"},
                timeout=15,
            )
        except requests.RequestException:
            interval += 2
            continue

        body = t.json()
        err = body.get("error")
        if not err and t.ok:
            return body
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
            continue
        if err == "access_denied":
            raise DeviceFlowError("Authorization was denied.")
        if err == "expired_token":
            raise DeviceFlowError("Code expired. Run login again.")
        raise DeviceFlowError(body.get("error_description", err or f"HTTP {t.status_code}"))

    raise DeviceFlowError("Code expired. Run login again.")
```

### Device flow security considerations

- **Phishing ("device code phishing")** is the main risk. An attacker can start a flow and trick a victim into entering the attacker's user code. Mitigations live mostly on the server (see section 8), but the CLI should display the client name and requested scopes, and should never ask the user to paste a code it didn't generate.
- Treat `device_code` as a secret. It's effectively a bearer credential until it expires.
- Request the **minimum scopes**. RFC 9700 says token privileges SHOULD be restricted to the minimum required for the use case ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)).

---

## 3. Alternative: Loopback Redirect with PKCE

When a browser is available on the same machine, this is smoother than typing a code. [RFC 8252](https://www.rfc-editor.org/info/rfc8252/) specifies loopback redirects of the form `http://127.0.0.1:{port}/{path}`, and the authorization server must allow any port at request time so clients can use an ephemeral port. Plain HTTP is acceptable here because the request never leaves the device. Public clients MUST use PKCE ([RFC 9700](https://datatracker.ietf.org/doc/rfc9700/)).

Implementation rules, per the RFC 8252 guidance summarized by [NHIMG](https://nhimg.org/oauth-native-apps-guide): open the port only for the duration of the request, bind only to the loopback interface, and use the IP literal rather than `localhost`.

```go
func LoopbackLogin(ctx context.Context, meta *ServerMetadata, clientID string, scopes []string) (*TokenResponse, error) {
    // PKCE: S256 only, never "plain"
    verifier := randomURLSafe(64)
    sum := sha256.Sum256([]byte(verifier))
    challenge := base64.RawURLEncoding.EncodeToString(sum[:])
    state := randomURLSafe(32)

    ln, err := net.Listen("tcp", "127.0.0.1:0") // ephemeral port, loopback only
    if err != nil {
        return nil, err
    }
    defer ln.Close()
    redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)

    type result struct {
        code string
        err  error
    }
    done := make(chan result, 1)

    srv := &http.Server{
        ReadHeaderTimeout: 5 * time.Second,
        Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            if r.URL.Path != "/callback" {
                http.NotFound(w, r)
                return
            }
            q := r.URL.Query()
            if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
                http.Error(w, "state mismatch", http.StatusBadRequest)
                done <- result{err: errors.New("state mismatch (possible CSRF)")}
                return
            }
            if iss := q.Get("iss"); iss != "" && iss != meta.Issuer { // RFC 9207 mix-up defence
                http.Error(w, "issuer mismatch", http.StatusBadRequest)
                done <- result{err: errors.New("issuer mismatch")}
                return
            }
            if e := q.Get("error"); e != "" {
                fmt.Fprintln(w, "Login failed. You can close this window.")
                done <- result{err: fmt.Errorf("authorization error: %s", e)}
                return
            }
            fmt.Fprintln(w, "Login complete. You can close this window and return to the terminal.")
            done <- result{code: q.Get("code")}
        }),
    }
    go srv.Serve(ln)
    defer srv.Shutdown(context.Background())

    authURL := meta.AuthorizationEndpoint + "?" + url.Values{
        "response_type":         {"code"},
        "client_id":             {clientID},
        "redirect_uri":          {redirectURI},
        "scope":                 {strings.Join(scopes, " ")},
        "state":                 {state},
        "code_challenge":        {challenge},
        "code_challenge_method": {"S256"},
    }.Encode()

    fmt.Fprintf(os.Stderr, "Opening browser. If it doesn't open, visit:\n  %s\n", authURL)
    _ = openBrowser(authURL)

    ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
    defer cancel()

    select {
    case <-ctx.Done():
        return nil, errors.New("timed out waiting for browser login")
    case res := <-done:
        if res.err != nil {
            return nil, res.err
        }
        return exchangeCode(ctx, meta, clientID, res.code, verifier, redirectURI)
    }
}

func randomURLSafe(n int) string {
    b := make([]byte, n)
    if _, err := rand.Read(b); err != nil { // crypto/rand
        panic(err)
    }
    return base64.RawURLEncoding.EncodeToString(b)
}
```

Do not use embedded webviews for login. RFC 8252 says native app authorization requests should only be made through external user-agents, primarily the user's browser ([IETF Datatracker](https://datatracker.ietf.org/doc/rfc8252/)).

---

## 4. Working with JWTs on the Client

### Rule 1: Access tokens are opaque to the CLI

Even if your access token happens to be a JWT, the CLI is not its audience. The API validates it. The client should:

- **Not** make authorization decisions from access-token claims.
- **Not** break if the server switches to opaque tokens.
- Use `expires_in` from the token response as the source of truth for expiry.

It's acceptable to decode (without verifying) the `exp` claim as a hint when `expires_in` is missing, but never trust anything else from an unverified decode.

```go
// UnverifiedExpiry is a HINT ONLY. Never use claims from this for authorization.
func UnverifiedExpiry(token string) (time.Time, bool) {
    parts := strings.Split(token, ".")
    if len(parts) != 3 {
        return time.Time{}, false // opaque token
    }
    payload, err := base64.RawURLEncoding.DecodeString(parts[1])
    if err != nil {
        return time.Time{}, false
    }
    var c struct {
        Exp int64 `json:"exp"`
    }
    if json.Unmarshal(payload, &c) != nil || c.Exp == 0 {
        return time.Time{}, false
    }
    return time.Unix(c.Exp, 0), true
}
```

### Rule 2: ID tokens must be fully validated

If you use OpenID Connect and display "Logged in as alice@example.com" from the ID token, you are consuming it, so you must validate it. [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) requires that callers can specify an allowed algorithm set and that no other algorithms are used, that all cryptographic operations are validated with the whole JWT rejected on any failure, and that keys used match the `iss` issuer.

Validation checklist:

| Check | Requirement |
|---|---|
| `alg` | Allowlist (e.g. `RS256`, `ES256`). Reject `none` and unexpected HMAC algorithms |
| Signature | Verify against the issuer's JWKS (`jwks_uri` from discovery) |
| `iss` | Exactly equals the discovered issuer |
| `aud` | Contains your `client_id` |
| `exp` / `nbf` / `iat` | Enforce, allowing small clock skew (30–60 s) |
| `nonce` | Matches the one you sent, if you sent one (browser flow) |

```go
import (
    "github.com/MicahParks/keyfunc/v3"
    "github.com/golang-jwt/jwt/v5"
)

type IDClaims struct {
    Email string `json:"email"`
    Nonce string `json:"nonce"`
    jwt.RegisteredClaims
}

func ValidateIDToken(ctx context.Context, raw string, meta *ServerMetadata, clientID string) (*IDClaims, error) {
    jwks, err := keyfunc.NewDefaultCtx(ctx, []string{meta.JWKSURI})
    if err != nil {
        return nil, fmt.Errorf("load JWKS: %w", err)
    }

    claims := &IDClaims{}
    _, err = jwt.ParseWithClaims(raw, claims, jwks.Keyfunc,
        jwt.WithValidMethods([]string{"RS256", "ES256"}), // algorithm allowlist
        jwt.WithIssuer(meta.Issuer),
        jwt.WithAudience(clientID),
        jwt.WithExpirationRequired(),
        jwt.WithLeeway(60*time.Second),
    )
    if err != nil {
        return nil, fmt.Errorf("invalid id_token: %w", err)
    }
    return claims, nil
}
```

Python equivalent with PyJWT:

```python
import jwt
from jwt import PyJWKClient

def validate_id_token(raw: str, meta: dict, client_id: str) -> dict:
    jwks = PyJWKClient(meta["jwks_uri"])
    key = jwks.get_signing_key_from_jwt(raw).key
    return jwt.decode(
        raw,
        key,
        algorithms=["RS256", "ES256"],  # never derive this from the token header
        audience=client_id,
        issuer=meta["issuer"],
        leeway=60,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
```

### Common JWT mistakes in CLIs

- Passing `algorithms=jwt.get_unverified_header(t)["alg"]`. This lets the attacker choose the algorithm.
- Using `jwt.decode(..., options={"verify_signature": False})` and then trusting `sub` or `roles`.
- Storing a decoded JWT's claims as the "session" instead of the token response.
- Logging the full JWT in `--debug` output.

---

## 5. Token Storage

### Storage hierarchy

Use the most secure option available, and make the fallback explicit:

| Priority | Backend | When |
|---|---|---|
| 1 | Environment variable (`MYCLI_TOKEN`) | CI or explicit override. Read-only, never written |
| 2 | OS keyring | Default on desktops |
| 3 | Encrypted file | Keyring unavailable, user opted in |
| 4 | Plaintext file, mode `0600` | Headless Linux without Secret Service. Warn the user once |

OS keyring options:

- **Go:** [zalando/go-keyring](https://github.com/zalando/go-keyring) provides get/set/delete against the system keyring on macOS, Linux/BSD (D-Bus), and Windows.
- **Python:** [keyring](https://keyring.readthedocs.io/en/stable/) supports macOS Keychain, Freedesktop Secret Service, KWallet, and Windows Credential Locker.

Note the keyring library's own caveat: on macOS, any Python script run by the same Python executable can read secrets created by `keyring` without an OS prompt ([keyring docs](https://keyring.readthedocs.io/en/stable/)). A keyring protects against other users and disk theft, not against malicious code running as the same user. Size your threat model accordingly.

### What to store

```go
type Session struct {
    Version      int       `json:"v"`
    Issuer       string    `json:"iss"`
    ClientID     string    `json:"client_id"`
    Subject      string    `json:"sub"`
    AccessToken  string    `json:"access_token"`
    RefreshToken string    `json:"refresh_token,omitempty"`
    TokenType    string    `json:"token_type"`
    Scope        string    `json:"scope,omitempty"`
    ExpiresAt    time.Time `json:"expires_at"`
    ObtainedAt   time.Time `json:"obtained_at"`
}

func NewSession(t *TokenResponse, now time.Time) *Session {
    s := &Session{
        Version:      1,
        AccessToken:  t.AccessToken,
        RefreshToken: t.RefreshToken,
        TokenType:    t.TokenType,
        Scope:        t.Scope,
        ObtainedAt:   now,
    }
    if t.ExpiresIn > 0 {
        s.ExpiresAt = now.Add(time.Duration(t.ExpiresIn) * time.Second)
    } else if exp, ok := UnverifiedExpiry(t.AccessToken); ok {
        s.ExpiresAt = exp
    }
    return s
}

// Never let secrets leak via fmt, %v, or structured logs.
func (s Session) String() string   { return fmt.Sprintf("Session{sub=%s, exp=%s}", s.Subject, s.ExpiresAt) }
func (s Session) GoString() string { return s.String() }
func (s Session) LogValue() slog.Value {
    return slog.GroupValue(slog.String("sub", s.Subject), slog.Time("exp", s.ExpiresAt))
}
```

Store non-secret metadata (profile name, issuer, user, expiry) in a plain config file, and only the secret payload in the keyring. This lets `mycli auth status` work without unlocking the keyring.

### Token store interface

```go
type TokenStore interface {
    Load(profile string) (*Session, error)
    Save(profile string, s *Session) error
    Delete(profile string) error
}

var ErrNotLoggedIn = errors.New("not logged in; run `mycli login`")
```

### Keyring backend (Go)

```go
import "github.com/zalando/go-keyring"

const keyringService = "mycli"

type KeyringStore struct{}

func (KeyringStore) Save(profile string, s *Session) error {
    b, err := json.Marshal(s)
    if err != nil {
        return err
    }
    return keyring.Set(keyringService, profile, string(b))
}

func (KeyringStore) Load(profile string) (*Session, error) {
    v, err := keyring.Get(keyringService, profile)
    if errors.Is(err, keyring.ErrNotFound) {
        return nil, ErrNotLoggedIn
    }
    if err != nil {
        return nil, err
    }
    var s Session
    if err := json.Unmarshal([]byte(v), &s); err != nil {
        return nil, fmt.Errorf("corrupt credential entry: %w", err)
    }
    return &s, nil
}

func (KeyringStore) Delete(profile string) error {
    err := keyring.Delete(keyringService, profile)
    if errors.Is(err, keyring.ErrNotFound) {
        return nil
    }
    return err
}
```

Size limits: Windows Credential Manager caps a credential blob at roughly 2.5 KB, and large JWTs (especially with an ID token) can exceed it. Options: store only the refresh token in the keyring and keep the short-lived access token in memory, split across multiple entries, or compress. Test with your real token sizes.

### File backend with safe permissions (Go)

```go
type FileStore struct{ Dir string }

func DefaultConfigDir() (string, error) {
    if d := os.Getenv("MYCLI_CONFIG_DIR"); d != "" {
        return d, nil
    }
    base, err := os.UserConfigDir() // XDG_CONFIG_HOME, ~/Library/Application Support, %AppData%
    if err != nil {
        return "", err
    }
    return filepath.Join(base, "mycli"), nil
}

func (f FileStore) path(profile string) string {
    return filepath.Join(f.Dir, "credentials-"+sanitize(profile)+".json")
}

func (f FileStore) Save(profile string, s *Session) error {
    if err := os.MkdirAll(f.Dir, 0o700); err != nil {
        return err
    }
    b, err := json.Marshal(s)
    if err != nil {
        return err
    }
    // Atomic write: temp file in the same dir, fsync, rename.
    tmp, err := os.CreateTemp(f.Dir, ".cred-*")
    if err != nil {
        return err
    }
    defer os.Remove(tmp.Name()) // no-op after successful rename
    if err := tmp.Chmod(0o600); err != nil {
        tmp.Close()
        return err
    }
    if _, err := tmp.Write(b); err != nil {
        tmp.Close()
        return err
    }
    if err := tmp.Sync(); err != nil {
        tmp.Close()
        return err
    }
    if err := tmp.Close(); err != nil {
        return err
    }
    return os.Rename(tmp.Name(), f.path(profile))
}

func (f FileStore) Load(profile string) (*Session, error) {
    p := f.path(profile)
    fi, err := os.Stat(p)
    if errors.Is(err, os.ErrNotExist) {
        return nil, ErrNotLoggedIn
    }
    if err != nil {
        return nil, err
    }
    if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
        return nil, fmt.Errorf("%s is accessible by other users (mode %o); run: chmod 600 %s",
            p, fi.Mode().Perm(), p)
    }
    b, err := os.ReadFile(p)
    if err != nil {
        return nil, err
    }
    var s Session
    if err := json.Unmarshal(b, &s); err != nil {
        return nil, err
    }
    return &s, nil
}

func (f FileStore) Delete(profile string) error {
    err := os.Remove(f.path(profile))
    if errors.Is(err, os.ErrNotExist) {
        return nil
    }
    return err
}
```

On Windows, Unix permission bits are not meaningful. Files under `%AppData%` inherit the user-profile ACL, which is usually adequate; prefer the Credential Manager anyway.

### Composite store with fallback and env override

```go
type CompositeStore struct {
    Primary   TokenStore
    Fallback  TokenStore
    warned    bool
}

func (c *CompositeStore) Load(profile string) (*Session, error) {
    if tok := os.Getenv("MYCLI_TOKEN"); tok != "" {
        return &Session{AccessToken: tok, TokenType: "Bearer"}, nil // no refresh, no expiry
    }
    s, err := c.Primary.Load(profile)
    if err == nil || errors.Is(err, ErrNotLoggedIn) && c.Fallback == nil {
        return s, err
    }
    return c.Fallback.Load(profile)
}

func (c *CompositeStore) Save(profile string, s *Session) error {
    if err := c.Primary.Save(profile, s); err == nil {
        _ = c.Fallback.Delete(profile) // don't leave a stale plaintext copy around
        return nil
    } else if !c.warned {
        fmt.Fprintf(os.Stderr, "warning: system keyring unavailable (%v); storing credentials in a 0600 file\n", err)
        c.warned = true
    }
    return c.Fallback.Save(profile, s)
}

func (c *CompositeStore) Delete(profile string) error {
    return errors.Join(c.Primary.Delete(profile), c.Fallback.Delete(profile))
}
```

### Python keyring backend

```python
import json
import keyring
from keyring.errors import KeyringError, PasswordDeleteError

SERVICE = "mycli"

def save_session(profile: str, session: dict) -> None:
    keyring.set_password(SERVICE, profile, json.dumps(session))

def load_session(profile: str) -> dict | None:
    raw = keyring.get_password(SERVICE, profile)  # returns None if missing
    return json.loads(raw) if raw else None

def delete_session(profile: str) -> None:
    try:
        keyring.delete_password(SERVICE, profile)
    except PasswordDeleteError:
        pass
```

---

## 6. Secure Credential Handling

### Input: how secrets get into the CLI

| Method | Verdict | Reason |
|---|---|---|
| `--token=abc123` flag | Avoid | Ends up in shell history, `ps` output, CI logs |
| Interactive hidden prompt | Good | Not echoed, not in history |
| `--with-token` reading stdin | Good | Works with `pass`, `op`, `vault` pipes |
| Env var | Acceptable for CI | Visible to child processes and `/proc/<pid>/environ` for same user |
| `--token-file path` | Good | Check permissions before reading |

```go
import "golang.org/x/term"

func readSecret(prompt string) (string, error) {
    fd := int(os.Stdin.Fd())
    if term.IsTerminal(fd) {
        fmt.Fprint(os.Stderr, prompt)
        b, err := term.ReadPassword(fd) // no echo
        fmt.Fprintln(os.Stderr)
        return strings.TrimSpace(string(b)), err
    }
    // Piped: `op read op://vault/mycli/token | mycli login --with-token`
    b, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
    return strings.TrimSpace(string(b)), err
}
```

If someone passes a secret as a flag anyway, accept it but print a warning recommending `--with-token`.

### Output: keeping secrets out of logs

- Implement `String()`, `GoString()`, and `slog.LogValuer` on every type holding a secret (shown in section 5).
- Redact `Authorization`, `Cookie`, `Set-Cookie`, and any `*token*` / `*secret*` fields in `--debug` HTTP dumps.
- Never put tokens in URLs (query strings end up in proxy and server logs).
- Exclude credential files from crash reports, telemetry, and `mycli doctor` bundles.

```go
type redactingTransport struct{ next http.RoundTripper }

var sensitiveHeaders = []string{"Authorization", "Cookie", "Set-Cookie", "X-Api-Key"}

func (t redactingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
    if debugEnabled() {
        clone := r.Clone(r.Context())
        for _, h := range sensitiveHeaders {
            if clone.Header.Get(h) != "" {
                clone.Header.Set(h, "[REDACTED]")
            }
        }
        dump, _ := httputil.DumpRequestOut(clone, false) // headers only, no body
        fmt.Fprintf(os.Stderr, "%s\n", redactBodyTokens(dump))
    }
    return t.next.RoundTrip(r)
}

var tokenPattern = regexp.MustCompile(`("(?:access|refresh|id)_token"\s*:\s*")[^"]+`)

func redactBodyTokens(b []byte) []byte {
    return tokenPattern.ReplaceAll(b, []byte(`${1}[REDACTED]`))
}
```

### Transport security

- Never offer `--insecure` / `InsecureSkipVerify` for auth endpoints. If corporate proxies need it, support a custom CA bundle (`SSL_CERT_FILE`, `--ca-file`) instead.
- RFC 9700 says authorization responses MUST NOT be transmitted over unencrypted connections and recommends end-to-end TLS between client and resource server ([RFC Editor](https://www.rfc-editor.org/info/rfc9700/)). The loopback redirect is the only plain-HTTP exception.
- Set timeouts on every HTTP client. `http.DefaultClient` has none.

```go
func NewHTTPClient() *http.Client {
    return &http.Client{
        Timeout: 30 * time.Second,
        Transport: redactingTransport{next: &http.Transport{
            Proxy:               http.ProxyFromEnvironment,
            TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
            TLSHandshakeTimeout: 10 * time.Second,
        }},
    }
}
```

### Memory hygiene

Garbage-collected languages make true zeroization unreliable (strings are immutable and may be copied). Practical steps: keep secrets in `[]byte` where feasible and overwrite after use, avoid long-lived global copies, and never write secrets to temp files. Don't overinvest here; storage and logging leaks are far more common.

### Never embed a client secret

The CLI is a public client. If a provider forces a "secret" for desktop apps (some do), treat it as public information, not a security control.

---

## 7. Session Management

### Session lifecycle

```
 login ──▶ [valid] ──(near expiry)──▶ [refreshing] ──ok──▶ [valid]
              │                            │
              │ 401 from API               │ invalid_grant
              ▼                            ▼
        [refresh once] ──fail──▶ [logged out: prompt `mycli login`]
              
 logout ──▶ revoke refresh token at server ──▶ delete local credentials
```

### Proactive refresh

Refresh before expiry, with a buffer for clock skew and request latency:

```go
const refreshSkew = 60 * time.Second

func (s *Session) NeedsRefresh(now time.Time) bool {
    if s.ExpiresAt.IsZero() {
        return false // unknown expiry: rely on reactive 401 handling
    }
    return now.Add(refreshSkew).After(s.ExpiresAt)
}
```

### Refresh token rotation

[RFC 9700](https://datatracker.ietf.org/doc/rfc9700/notprepped/) states that refresh tokens for public clients MUST be sender-constrained or use refresh token rotation. With rotation, every refresh returns a **new** refresh token and invalidates the old one. If an old one is ever reused, the server assumes theft and revokes the whole token family.

Client consequences:

1. Always persist the new refresh token **before** using the new access token.
2. If the server omits `refresh_token` in the response, keep the old one.
3. Two processes refreshing at once with the same refresh token will trigger reuse detection and log the user out. You need cross-process locking.

### Concurrency-safe refresh (in-process and cross-process)

Users run `mycli a & mycli b &`, shell scripts loop over commands, and IDE integrations call the CLI in parallel. Use `singleflight` within the process and a file lock across processes, and re-read the store after acquiring the lock.

```go
import (
    "github.com/gofrs/flock"
    "golang.org/x/sync/singleflight"
)

type SessionManager struct {
    Store    TokenStore
    Meta     *ServerMetadata
    ClientID string
    Profile  string
    LockPath string
    HTTP     *http.Client

    sf singleflight.Group
}

var ErrSessionExpired = errors.New("session expired; run `mycli login`")

func (m *SessionManager) AccessToken(ctx context.Context) (string, error) {
    s, err := m.Store.Load(m.Profile)
    if err != nil {
        return "", err
    }
    if !s.NeedsRefresh(time.Now()) {
        return s.AccessToken, nil
    }
    v, err, _ := m.sf.Do("refresh", func() (any, error) {
        return m.refreshLocked(ctx)
    })
    if err != nil {
        return "", err
    }
    return v.(*Session).AccessToken, nil
}

func (m *SessionManager) refreshLocked(ctx context.Context) (*Session, error) {
    lock := flock.New(m.LockPath)
    lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
    defer cancel()
    ok, err := lock.TryLockContext(lctx, 100*time.Millisecond)
    if err != nil || !ok {
        return nil, fmt.Errorf("could not acquire credential lock: %w", err)
    }
    defer lock.Unlock()

    // Double-check: another process may have refreshed while we waited.
    s, err := m.Store.Load(m.Profile)
    if err != nil {
        return nil, err
    }
    if !s.NeedsRefresh(time.Now()) {
        return s, nil
    }
    if s.RefreshToken == "" {
        return nil, ErrSessionExpired
    }

    tok, err := m.refresh(ctx, s.RefreshToken)
    var oe *oauthError
    if errors.As(err, &oe) && oe.Code == "invalid_grant" {
        _ = m.Store.Delete(m.Profile) // revoked, rotated-away, or expired
        return nil, ErrSessionExpired
    }
    if err != nil {
        return nil, err // transient: keep existing credentials
    }

    next := NewSession(tok, time.Now())
    next.Subject, next.Issuer, next.ClientID = s.Subject, s.Issuer, s.ClientID
    if next.RefreshToken == "" {
        next.RefreshToken = s.RefreshToken // server didn't rotate
    }
    if err := m.Store.Save(m.Profile, next); err != nil {
        return nil, fmt.Errorf("refreshed but failed to persist: %w", err)
    }
    return next, nil
}

func (m *SessionManager) refresh(ctx context.Context, rt string) (*TokenResponse, error) {
    c := &DeviceFlowClient{HTTP: m.HTTP, Meta: m.Meta, ClientID: m.ClientID}
    var out TokenResponse
    err := c.postForm(ctx, m.Meta.TokenEndpoint, url.Values{
        "grant_type":    {"refresh_token"},
        "refresh_token": {rt},
        "client_id":     {m.ClientID},
    }, &out)
    return &out, err
}
```

### Reactive refresh: an authenticating RoundTripper

Proactive refresh handles most cases; this catches early revocation or clock drift. Retry **once** only, and only if the body can be replayed.

```go
type authTransport struct {
    next    http.RoundTripper
    session *SessionManager
}

func (t *authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
    tok, err := t.session.AccessToken(r.Context())
    if err != nil {
        return nil, err
    }
    req := r.Clone(r.Context())
    req.Header.Set("Authorization", "Bearer "+tok)

    resp, err := t.next.RoundTrip(req)
    if err != nil || resp.StatusCode != http.StatusUnauthorized {
        return resp, err
    }
    if r.Body != nil && r.GetBody == nil {
        return resp, nil // can't safely replay
    }
    resp.Body.Close()

    s, err := t.session.forceRefresh(r.Context())
    if err != nil {
        return nil, err
    }
    retry := r.Clone(r.Context())
    if r.GetBody != nil {
        if retry.Body, err = r.GetBody(); err != nil {
            return nil, err
        }
    }
    retry.Header.Set("Authorization", "Bearer "+s.AccessToken)
    return t.next.RoundTrip(retry)
}
```

`forceRefresh` is the same as `refreshLocked` but skips the `NeedsRefresh` short-circuit unless the stored access token differs from the one that just got a 401 (meaning another process already refreshed).

### Logout and revocation

Revoke server-side first (best effort), then always delete locally. Use the OAuth token revocation endpoint (RFC 7009), revoking the refresh token, which typically invalidates associated access tokens too.

```go
func (m *SessionManager) Logout(ctx context.Context) error {
    s, err := m.Store.Load(m.Profile)
    if errors.Is(err, ErrNotLoggedIn) {
        return nil
    }
    if err == nil && m.Meta.RevocationEndpoint != "" {
        tok, hint := s.RefreshToken, "refresh_token"
        if tok == "" {
            tok, hint = s.AccessToken, "access_token"
        }
        form := url.Values{"token": {tok}, "token_type_hint": {hint}, "client_id": {m.ClientID}}
        req, _ := http.NewRequestWithContext(ctx, http.MethodPost, m.Meta.RevocationEndpoint,
            strings.NewReader(form.Encode()))
        req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
        if resp, rerr := m.HTTP.Do(req); rerr != nil {
            fmt.Fprintf(os.Stderr, "warning: could not revoke token on server: %v\n", rerr)
        } else {
            resp.Body.Close()
        }
    }
    return m.Store.Delete(m.Profile) // always clear local state
}
```

### Multiple accounts and profiles

Support `--profile` / `MYCLI_PROFILE` from day one; retrofitting it is painful.

```toml
# ~/.config/mycli/config.toml  (no secrets in here)
active_profile = "work"

[profiles.work]
issuer = "https://auth.example.com"
user   = "alice@example.com"
expires_at = "2026-12-01T10:00:00Z"

[profiles.personal]
issuer = "https://auth.example.com"
user   = "alice@gmail.com"
```

Keyring entries are keyed by profile (`service=mycli`, `account=work`).

### The `auth status` command

Users and support teams need this. Show identity, expiry, scopes, and storage location, never the token itself.

```
$ mycli auth status
✓ Logged in to auth.example.com as alice@example.com (profile: work)
  Token storage:  macOS Keychain
  Scopes:         repo:read, deploy
  Access token:   expires in 42m (auto-refresh enabled)
  Refresh token:  present
```

Provide `mycli auth token` (prints the access token to stdout for piping into `curl`) as an explicit opt-in command, so the token is only shown when deliberately requested.

### Session policy knobs

| Policy | Typical value | Enforced by |
|---|---|---|
| Access token lifetime | 5–60 min | Server |
| Refresh token idle timeout | 7–30 days | Server |
| Refresh token absolute lifetime | 30–90 days | Server |
| Client-side refresh skew | 60 s | CLI |
| Device code lifetime | 10–15 min | Server |
| Lock acquisition timeout | 10–15 s | CLI |

---

## 8. Server-Side Requirements

If you also own the authorization server, these make the CLI flows safe.

**Device flow endpoints**

- Generate user codes with enough entropy and a typo-resistant alphabet (RFC 8628 §6.1 suggests, for example, uppercase consonants that avoid ambiguous characters), and format them for readability (`WDJB-MJHT`).
- Rate-limit both the device authorization endpoint and user-code entry to prevent brute force.
- Enforce the polling `interval` and return `slow_down` to clients that ignore it.
- Make `device_code` single-use and short-lived.
- On the approval page, show the client name, requested scopes, and ideally the approximate location/IP of the requesting device to help users spot phishing.

**Tokens**

- Short-lived, audience-restricted access tokens. RFC 9700 says authorization servers SHOULD ensure access tokens are sender-constrained and audience-restricted ([RFC Editor](https://www.rfc-editor.org/info/rfc9700/)).
- Refresh token rotation with reuse detection, or sender-constraining via DPoP or mTLS ([RFC 9700](https://datatracker.ietf.org/doc/rfc9700/notprepped/)).
- A revocation endpoint and a user-facing "active sessions" page listing CLI sessions with revoke buttons.

**Browser flow**

- Require PKCE with S256 for public clients, and reject `plain` ([NHIMG summary of RFC 9700 and ASVS](https://nhimg.org/oauth-native-apps-guide)).
- Exact redirect URI matching, except the port for loopback redirects ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)).
- Return `iss` in authorization responses (RFC 9207) to defend against mix-up attacks.

---

## 9. Testing Strategy

### Unit tests with a fake authorization server

```go
func TestDeviceFlow_SlowDownThenSuccess(t *testing.T) {
    var polls int32
    mux := http.NewServeMux()
    mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
        json.NewEncoder(w).Encode(map[string]any{
            "device_code": "dev-123", "user_code": "ABCD-EFGH",
            "verification_uri": "https://example.test/device",
            "expires_in": 30, "interval": 1,
        })
    })
    mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
        n := atomic.AddInt32(&polls, 1)
        w.Header().Set("Content-Type", "application/json")
        switch n {
        case 1:
            w.WriteHeader(400)
            fmt.Fprint(w, `{"error":"authorization_pending"}`)
        case 2:
            w.WriteHeader(400)
            fmt.Fprint(w, `{"error":"slow_down"}`)
        default:
            fmt.Fprint(w, `{"access_token":"at","refresh_token":"rt","token_type":"Bearer","expires_in":3600}`)
        }
    })
    srv := httptest.NewServer(mux)
    defer srv.Close()

    c := &DeviceFlowClient{
        HTTP:     srv.Client(),
        Meta:     &ServerMetadata{DeviceAuthorizationEndpoint: srv.URL + "/device", TokenEndpoint: srv.URL + "/token"},
        ClientID: "cli",
    }
    d, err := c.Start(context.Background())
    require.NoError(t, err)
    tok, err := c.Poll(context.Background(), d)
    require.NoError(t, err)
    require.Equal(t, "at", tok.AccessToken)
    require.EqualValues(t, 3, atomic.LoadInt32(&polls))
}
```

Inject a clock and a sleep function in production code so tests don't actually wait through `slow_down` intervals.

### Keyring in tests and CI

`go-keyring` ships a mock (`keyring.MockInit()`) that swaps in an in-memory provider, so tests don't touch the real OS keyring. In Python, set a null or in-memory backend via `keyring.set_keyring(...)` in test fixtures.

### Test matrix

| Area | Cases |
|---|---|
| Device flow | pending, slow_down, denied, expired, network error mid-poll, Ctrl+C |
| Loopback | state mismatch, `error` param, timeout, port in use, `iss` mismatch |
| Storage | keyring unavailable → file fallback; bad file perms; corrupt JSON; oversize blob on Windows |
| Refresh | rotation persisted; server omits new RT; `invalid_grant` → logout; two processes refresh concurrently |
| Logout | revocation endpoint down → local creds still deleted |
| Logging | `--debug` output contains no token substrings (grep test) |

A useful regression test: run the CLI with `--debug` against the fake server, capture stderr, and assert none of the issued token strings appear.

---

## 10. Security Checklist

**Flows**
- [ ] No embedded client secret; registered as a public client
- [ ] Device flow honors `interval`, adds 5 s on `slow_down`, stops on `expired_token` / `access_denied`
- [ ] Browser flow uses PKCE S256, random `state`, loopback IP literal on an ephemeral port, system browser
- [ ] Endpoints come from discovery; issuer is checked
- [ ] Minimum scopes requested
- [ ] No password grant

**Tokens and JWTs**
- [ ] Access tokens treated as opaque
- [ ] ID tokens validated: alg allowlist, signature via JWKS, `iss`, `aud`, `exp`
- [ ] Expiry computed from `expires_in` at receipt time

**Storage**
- [ ] OS keyring by default; file fallback is `0600`, atomic, permission-checked on read
- [ ] Fallback is announced to the user
- [ ] Secrets separated from non-secret config
- [ ] Windows blob size limits tested

**Handling**
- [ ] No secrets accepted via flags without a warning; stdin and hidden prompt supported
- [ ] Secret-bearing types redact themselves in logs
- [ ] `--debug` redacts headers and token fields
- [ ] TLS verification cannot be disabled for auth; custom CA supported
- [ ] Timeouts on all HTTP clients

**Sessions**
- [ ] Proactive refresh with skew; reactive single retry on 401
- [ ] Rotated refresh tokens persisted before use
- [ ] Cross-process file lock plus re-read after lock
- [ ] `invalid_grant` clears local credentials and prompts re-login
- [ ] Logout revokes server-side and always deletes locally
- [ ] Profiles supported; `auth status` never prints secrets

---

## 11. References

- [RFC 8628: OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628.html)
- [OAuth.net: Device Authorization Grant overview](https://oauth.net/2/grant-types/device-code/)
- [RFC 9700: Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700.html)
- [OAuth.net: Security BCP summary](https://oauth.net/2/oauth-best-practice/)
- [RFC 8252: OAuth 2.0 for Native Apps](https://www.rfc-editor.org/info/rfc8252/)
- [OAuth.net: Native Apps overview](https://oauth.net/2/native-apps/)
- [RFC 8725: JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html)
- [NHIMG: OAuth for Native Apps guide (RFC 8252, PKCE, loopback)](https://nhimg.org/oauth-native-apps-guide)
- [zalando/go-keyring](https://github.com/zalando/go-keyring)
- [Python keyring documentation](https://keyring.readthedocs.io/en/stable/)
- [Authlib RFC 8628 implementation (server side, Python)](https://docs.authlib.org/en/latest/oauth2/specs/rfc8628.html)
