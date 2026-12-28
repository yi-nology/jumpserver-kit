// Package jmsapi is the JumpServer REST protocol layer.
//
// It speaks to v4 and v5 alike. That is not an aspiration: the endpoint table
// (api.go), the authentication header, the connection-token body and the
// response shapes are the same on both versions, and version.go records the
// evidence — read from the upstream v4.10.20-lts source, not from a wiki.
//
// Why it lives in the kit.
//
// Both MCP servers talk to the same bastion, with the same credential, over
// the same wire format. While each server carried its own client, the two
// drifted, and the drift was not theoretical: the management plane's Truncate
// cuts on a rune boundary, because a byte slice can slice a multi-byte
// character in half and emit invalid UTF-8 into a JSON result; the execution
// plane's Truncate still cut on a byte boundary, because it was a copy of the
// older one. The same known bug, fixed on one side only.
//
// So the protocol now has exactly one home. What belongs here is the WIRE:
// the transport, the authentication shape, the two list shapes the API mixes,
// the labelled-choice fields, the retry policy, the pagination convention.
//
// What does not belong here is MEANING. "Does this permission actually let
// anybody in" is a rule about the bastion's data model, not about its
// transport, so it stays in the management plane's repository. Keeping the
// line here is what stops this package from turning into a second business
// layer: it knows how to ask and how to read the answer, never what the answer
// means.
//
// The layer takes primitives rather than a configuration struct, so no
// server's conf package can leak into it and no server can drift from it.
package jmsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oekit/concurrency/ratelimit"
	"github.com/oekit/concurrency/retry"
	"golang.org/x/time/rate"

	"github.com/yi-nology/jumpserver-kit/pkg/errs"
)

// Options configures a Client.
//
// The fields are primitives on purpose: this package is shared by two servers
// that read their configuration differently, and a configuration struct here
// would tie the protocol to one of them.
type Options struct {
	// BaseURL is the root of the JumpServer deployment, without a trailing
	// slash and without /api/v1 (the client appends that itself).
	BaseURL string

	// Token is the JumpServer PrivateToken, presented as
	//
	//	Authorization: Token <key>
	//
	// v5 removed the classic AccessKey/Bearer authentication class, and the
	// OAuth tokens from POST /api/v1/authentication/tokens/ expire after 24h,
	// which makes them useless for a long-running MCP process.
	//
	// ⚠️ It is NOT a v5-only credential: v4 registers
	// PrivateTokenAuthentication too, which is DRF's TokenAuthentication
	// with model=PrivateToken — so the same header means the same thing on
	// both versions, and a deployment that can mint a PrivateToken needs no
	// other credential form at all.
	Token string

	// Credential is the LOGIN material, used when Token is empty.
	//
	// It is a separate form because it expires: the PrivateToken does not,
	// the Bearer token does. See auth.go.
	Credential Credential

	// Version says which JumpServer release the deployment runs: "auto",
	// a generation ("v4", "v5"), or an exact release such as "v5.3.0"
	// (also accepts the deployment's own spelling, e.g. "v5.2.1-ce").
	//
	// ⚠️ It is not a feature switch in the code: the code asks about
	// CAPABILITIES (see capability.go). The setting only answers what the
	// operator knows when the automatic probe cannot see it. An exact
	// release enables the minor-release capabilities (5.3.0's Agent / MCP
	// API); a bare generation leaves those Unknown until the probe reports
	// the concrete release. See version.go.
	Version string

	// Timeout bounds a single API call. Zero means no client-side bound.
	Timeout time.Duration

	// HTTPClient replaces the client used for the calls. A nil one means a
	// client with the given Timeout. It exists for the callers that bring
	// their own transport — a test server's client, say.
	HTTPClient *http.Client

	// RequestsPerSecond caps how fast the client calls the bastion. The
	// bastion is a monolith; a runaway agent does not need to find that out
	// the hard way. Zero disables the limiter.
	RequestsPerSecond float64

	// Burst is the allowance for a call that legitimately needs several
	// requests at once (a list plus its details).
	Burst int
}

// Client talks to the JumpServer REST API.
//
// It is the protocol layer: it knows the endpoints' shapes, not their
// meaning. A caller that wants to know what a permission grants asks the
// management plane's repository, not this package.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client

	// Credential is the login material, used when Token is empty.
	Credential Credential

	// versionSetting is the CONFIGURED version ("" / "auto" = detect it). It
	// is kept apart from the resolved one because "the operator said v4" and
	// "we worked out that it is v4" are different facts, and the doctor
	// reports them differently.
	versionSetting string

	// profile is what the deployment HAS, and profileMu guards it. It is
	// resolved once — see Profile. A failed detection is remembered as an
	// UNKNOWN profile rather than as a guess (see Profile.MayPresent for why
	// the guess errs the way it does).
	profileMu       sync.Mutex
	profile         Profile
	profileResolved bool
	versionErr      error
	// profileFailedAt is when the last detection failed, so the failure is
	// remembered for a window rather than for ever. See profileFailureTTL.
	profileFailedAt time.Time

	// detectMu guards the remembered detection, which is kept apart from
	// the profile so the doctor can report what the deployment looks like
	// even when the setting says something else.
	detectMu sync.Mutex
	detected detection

	// bearerMu guards the remembered Bearer token and bearerToken itself.
	// The token belongs to one deployment, so the lock belongs to the
	// client rather than to the package.
	bearerMu    sync.Mutex
	bearerToken bearerToken

	// sessionHTTP is the client the LOGIN path uses, and sessionJar is the
	// cookie jar it carries.
	//
	// They are separate from HTTP on purpose, and not merely for
	// convenience: the MFA challenge is answered by the bastion's Django
	// SESSION, so the cookie the login sets has to come along — but a
	// request carrying a valid session cookie is authenticated AS THE
	// SESSION USER by Django's session backend, which is the wrong
	// identity for a call that is supposed to act as the token owner.
	// ⇒ The two paths must not share cookies, so the ordinary client has
	// no jar at all.
	sessionHTTP *http.Client
	sessionJar  http.CookieJar

	// limiter keeps a runaway caller from hammering the bastion.
	limiter *ratelimit.TokenBucket
}

// New builds a client.
//
// The token is not required here: the client is also built for the commands
// that only need the catalogue, and for the tests. What a missing token
// breaks is the API calls, not the construction.
func New(opts Options) *Client {
	c := &Client{
		BaseURL:        strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/"),
		Token:          opts.Token,
		Credential:     opts.Credential,
		versionSetting: strings.TrimSpace(opts.Version),
		HTTP: &http.Client{
			Timeout:       opts.Timeout,
			Transport:     directTransport(),
			CheckRedirect: redirectRefuser,
		},
	}
	if opts.HTTPClient != nil {
		c.HTTP = opts.HTTPClient
	}
	// The login path gets a client of its own, with a cookie jar: the MFA
	// challenge is answered by the bastion's Django session, so the cookie
	// has to survive from the login to the challenge. The jar must NOT be on
	// the ordinary client — see the field's comment.
	jar, _ := cookiejar.New(nil)
	c.sessionJar = jar
	c.sessionHTTP = &http.Client{
		Timeout:       opts.Timeout,
		Transport:     directTransport(),
		CheckRedirect: redirectRefuser,
		Jar:           jar,
	}
	if opts.HTTPClient != nil {
		// The caller's client is honoured for the TRANSPORT (a test
		// server's client, say) and for the timeout; the jar is ours.
		if opts.HTTPClient.Transport != nil {
			c.sessionHTTP.Transport = opts.HTTPClient.Transport
		}
		if opts.HTTPClient.Timeout > 0 {
			c.sessionHTTP.Timeout = opts.HTTPClient.Timeout
		}
	}
	if opts.RequestsPerSecond > 0 {
		burst := opts.Burst
		if burst <= 0 {
			burst = 1
		}
		c.limiter = ratelimit.NewTokenBucket(rate.Limit(opts.RequestsPerSecond), burst)
	}
	return c
}

// redirectRefuser keeps every redirect on the caller's plate — and says so
// loudly when a redirect tries to leave the bastion's host.
//
// The bastion's API does not redirect (every path this client speaks carries
// its trailing slash), so the ordinary answer is ErrUseLastResponse: the
// caller sees the 302 and its Location and can say so, instead of the client
// silently walking somewhere else.
//
// ⚠️ The one case that is NOT handed back as a raw 302: a redirect whose
// target leaves the bastion's host (or leaves http/https). That answer is an
// error naming the target — a response the caller might parse as data is
// exactly the wrong shape for "the endpoint moved sideways". net/http strips
// the Authorization header on cross-host redirects, but the session cookie
// jar would still follow, and a credential-bearing client should not wander.
//
// ⚠️ Host pinning, not an IP-range policy, on purpose: the bastion's address
// is operator-configured and runs the gamut from loopbox test rigs to public
// deployments — an egress-style range table has no opinion worth encoding
// here. Same-host-or-refuse is the whole rule.
//
// ⚠️ Why not FOLLOW same-host redirects at all: the version probe is
// differential (two paths, compare the answers), which is redirect-robust
// either way — but no flow this client speaks has ever produced a 302
// (measured across v4 and v5 deployments), and following would hand the
// login/session cookie jar a redirect surface it does not need. Refusal is
// the honest default; the day a deployment needs following, that is a
// deliberate change with its own probe semantics, not a side effect.
func redirectRefuser(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil // the first hop is the request itself; nothing to judge yet
	}
	home := via[0].URL
	target := req.URL
	if target.Host != home.Host || (target.Scheme != "http" && target.Scheme != "https") {
		return fmt.Errorf("jmsapi: refusing a redirect away from the bastion host: %s -> %s",
			home.Host, target.Redacted())
	}
	return http.ErrUseLastResponse
}

// directTransport is the transport the bastion is reached through.
//
// It deliberately does NOT use the environment's HTTP proxy. The bastion is on
// a private network, and every request carries a long-lived API token:
// sending that through whatever proxy happens to be configured in the
// environment is wrong twice over — a private address does not belong on a
// public proxy, and a proxy that happens to be down (or pointed somewhere
// else) takes the whole service with it.
//
// The default transport's settings are kept; only the proxy is dropped.
func directTransport() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{Proxy: nil}
	}
	c := t.Clone()
	c.Proxy = nil
	return c
}

// Do performs an authenticated API call. `out` may be nil to discard the body.
//
// A failure is classified (see pkg/errs) so the caller can tell a rate limit
// from a permission problem from a transient hiccup — and only the failures
// that are safe to repeat are retried. "Worth retrying" and "safe to resend"
// are two different questions: a timeout is worth another try, but the server
// may well have applied the request the first time, so repeating it blindly
// could apply a side effect twice. A read may always be repeated; a write
// only when the server never saw it (a rate limit).
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	return retry.Do(ctx, c.readRetry(method), func(attempt int) error {
		return c.attempt(ctx, method, path, query, body, out)
	})
}

// readRetry is the retry policy every READ-shaped call shares — the JSON
// calls and GetBinary — so the two cannot drift in how patiently they wait.
func (c *Client) readRetry(method string) retry.Config {
	return retry.Config{
		Attempts:    3,
		Delay:       200 * time.Millisecond,
		Exponential: true,
		MaxDelay:    2 * time.Second,
		// Proportional jitter: a fixed jitter is negligible in the later
		// exponential rounds, which is exactly when a retry storm forms.
		JitterRatio: 0.25,
		Retryable:   func(err error) bool { return c.retryable(method, err) },
		// The bastion's own advice beats our backoff when it gives one.
		DelayHint: errs.RetryAfter,
	}
}

// staleBearer reports whether err is a 401 from a refreshable Bearer login
// credential.
//
// It is NOT stale when: the credential is a PrivateToken (never expires; a
// 401 means the token itself is wrong — repeating does not fix that), or the
// credential could not be OBTAINED at all (repeating would run the whole
// login and the MFA challenge again, and the error the caller finally sees
// would be the second failure's — which hides the first one's cause).
//
// Whether repeating is SAFE is a separate question and the caller's to
// answer: only a READ is ever repeated (see attempt's doc).
func (c *Client) staleBearer(err error) bool {
	if err == nil || c.Token != "" {
		return false
	}
	var credErr *CredentialError
	if errors.As(err, &credErr) {
		return false
	}
	var apiErr *errs.APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized
}

// withBearerRefresh runs op once; when it fails with a stale-Bearer 401 it
// invalidates the cached Bearer and runs op once more.
func withBearerRefresh[T any](c *Client, op func() (T, error)) (T, error) {
	v, err := op()
	if err == nil || !c.staleBearer(err) {
		return v, err
	}
	c.invalidateBearer()
	return op()
}

// authedGet starts a GET carrying the credential's Authorization header and
// waits for the rate limiter — the shared front half of the two binary
// reads. The caller closes resp.Body.
func (c *Client) authedGet(ctx context.Context, path string) (*http.Response, error) {
	u, err := c.apiURL(path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	auth, err := c.authorization(ctx)
	if err != nil {
		return nil, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call GET %s: %w", path, err)
	}
	return resp, nil
}

// apiError is the status error every call path reports: the server's words
// (bounded) plus its Retry-After advice.
func apiError(method, path string, resp *http.Response, body string) *errs.APIError {
	return &errs.APIError{
		Status:     resp.StatusCode,
		Method:     method,
		Path:       path,
		Body:       Truncate(body, 400),
		RetryAfter: retryAfter(resp),
	}
}

// GetBinary fetches a body that is NOT JSON — a replay archive, a rendered
// report — with the same credential, limiter and Bearer refresh as the JSON
// calls.
//
// ⚠️ Why it exists: two callers used to hand-build the request and set
// "Authorization: Token "+token themselves. With a login credential (the
// only option on v4, where no PrivateToken API exists) that header is
// "Token " with an empty key, the server answers 401, and — with no status
// check on one of the two — the 401's JSON body was fed to a tar reader,
// which reported "unexpected EOF" instead of a refused credential.
//
// ⚠️ The whole body lands in memory. For an archive that can reach gigabytes
// (a long session's replay) or a caller that pulls many of them, use
// GetBinaryTo instead — it streams straight into your writer.
func (c *Client) GetBinary(ctx context.Context, path string) ([]byte, error) {
	var raw []byte
	err := retry.Do(ctx, c.readRetry("GET"), func(attempt int) error {
		b, err := withBearerRefresh(c, func() ([]byte, error) {
			return c.doBinaryOnce(ctx, path)
		})
		if err == nil {
			raw = b
		}
		return err
	})
	return raw, err
}

// GetBinaryTo fetches a non-JSON body and streams it straight into w —
// GetBinary's job done without ever holding the whole body in memory: a
// long session's replay archive can reach gigabytes, and a caller that
// pulls several of them used to pay for all of them at once. Same
// credential, limiter and Bearer refresh as every other read; the retry
// replays the whole transfer (the caller must tolerate w receiving the
// bytes of a failed attempt — write to a scratch file and rename on
// success if that matters).
//
// Status errors keep GetBinary's honest shape: a >=400 answer is reported
// as an APIError with the (truncated) body BEFORE any byte reaches w —
// a 401's JSON body is never fed to a tar reader.
func (c *Client) GetBinaryTo(ctx context.Context, path string, w io.Writer) (int64, error) {
	var n int64
	err := retry.Do(ctx, c.readRetry("GET"), func(attempt int) error {
		written, err := withBearerRefresh(c, func() (int64, error) {
			return c.doBinaryToOnce(ctx, path, w)
		})
		if err == nil {
			n = written
		}
		return err
	})
	return n, err
}

// doBinaryToOnce is one streaming GET of a non-JSON body: the credential's
// own header (Token or the refreshed Bearer), the limiter, an honest status
// error — and, on success, the body piped into w instead of a []byte.
func (c *Client) doBinaryToOnce(ctx context.Context, path string, w io.Writer) (int64, error) {
	resp, err := c.authedGet(ctx, path)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		// Read (a bounded slice of) the error body so the APIError carries
		// the server's words; nothing has gone into w yet.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
		return 0, apiError("GET", path, resp, string(raw))
	}
	return io.Copy(w, resp.Body)
}

// doBinaryOnce is one GET of a non-JSON body: the credential's own header
// (Token or the refreshed Bearer), the limiter, and an honest status error —
// the body is not decoded as anything.
func (c *Client) doBinaryOnce(ctx context.Context, path string) ([]byte, error) {
	resp, err := c.authedGet(ctx, path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, apiError("GET", path, resp, string(raw))
	}
	return raw, nil
}

// attempt performs one call, refreshing an expired Bearer token once.
//
// The refresh is safe to repeat the request — but only for a READ, and only
// when the failure was the CREDENTIAL being stale:
//
//   - a 401 is usually the authentication layer refusing the request, so it
//     never reached the handler and was never applied. That is the same
//     reasoning the retry policy uses for a rate limit ("the server never
//     saw it"). ⚠️ But upstream also answers 401 from VIEWS (a session that
//     is no longer active, a command that was never accepted), and those are
//     indistinguishable from the authentication layer's refusal. Today they
//     are all validation branches with no side effect, so repeating is
//     harmless — but "harmless today" is not a property to rely on.
//   - ⇒ **only a read is repeated.** A write is NEVER sent twice on the
//     strength of a 401: the cost of a write that ran twice (an account
//     reset, a permission change) is not something a heuristic should
//     decide. A write that comes back 401 is reported, and the caller
//     decides.
//
// A PrivateToken is not refreshed: it does not expire, and a 401 with one
// means the token itself is wrong — which repeating does not fix.
func (c *Client) attempt(ctx context.Context, method, path string, query url.Values, body, out any) error {
	if !IsReadMethod(method) {
		err := c.doOnce(ctx, method, path, query, body, out)
		if c.staleBearer(err) {
			// A write is NEVER repeated (the 401 may have come from a view
			// with side effects), but the cached Bearer token WAS refused:
			// leave it in place and every later write keeps presenting the
			// same dead token. Invalidate it so the next call logs in
			// again, and tell the caller why its call failed.
			c.invalidateBearer()
			return fmt.Errorf("%w (the cached Bearer token was invalidated after 401; retry the call to authenticate again)", err)
		}
		return err
	}
	_, err := withBearerRefresh(c, func() (struct{}, error) {
		return struct{}{}, c.doOnce(ctx, method, path, query, body, out)
	})
	return err
}

// IsReadMethod reports whether an HTTP method only reads.
//
// Everything else writes. The rule is deliberately blunt: the method the
// caller names decides what happens, so the method has to be what the
// decision is about.
//
// This is PROTOCOL vocabulary (which methods read) and it is shared: the
// transport's retry-on-401 and the delegation tool's confirm gate both
// ask it. A copy is a second place for "read" to mean something else.
func IsReadMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// retryable reports whether this failure may be tried again.
//
// The policy table comes from guardx/toolfail: retryable says a retry can
// produce a different outcome, safe-to-resubmit says the server never saw the
// request. Only the two together (or a read) justify a repeat.
func (c *Client) retryable(method string, err error) bool {
	policy := errs.Policy(err)
	if !policy.Retryable {
		return false
	}
	if policy.SafeToResubmit {
		return true
	}
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// doOnce performs one attempt.
func (c *Client) doOnce(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u, err := c.apiURL(path)
	if err != nil {
		return err
	}
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		rdr = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return err
	}
	// ⚠️ The header is whatever the CREDENTIAL says, not what the version
	// says: "Token <PrivateToken>" on both v4 and v5, and "Bearer <token>"
	// when the deployment was reached with a login. See auth.go.
	auth, err := c.authorization(ctx)
	if err != nil {
		return err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	// The bucket is the last line of defence against a caller that loops.
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return err
		}
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("call %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return apiError(method, path, resp, string(raw))
	}
	if out == nil {
		return nil
	}
	// Several v5 endpoints answer a successful write with 204 and an empty
	// body — PUT /accounts/gathered-accounts/status/ and every DELETE among
	// them. Decoding that as JSON turns a write that worked into
	// "unexpected end of JSON input", which reads as a failure and, worse,
	// makes the caller believe nothing happened.
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s: %w (body starts: %s)", path, err, Truncate(string(raw), 160))
	}
	return nil
}

// raw performs one request with the caller's own headers and no
// authentication of its own, and returns the status and the body.
//
// ⚠️ It is deliberately UNEXPORTED: it is the one way to put a header of
// this client's choosing on the wire, and the delegation credential travels
// through it. A public one would be an exit the mechanical guard cannot
// see — a future caller could present a delegation credential without
// asking whether the deployment has the scheme.
//
// It exists for JumpServer's AI delegation scheme, whose credential must not
// travel together with the long-lived token. Two properties matter:
//
//   - it is NOT retried. A delegation credential is a single-use nonce, so a
//     retried request would be rejected as a replay — the retry would turn a
//     transient hiccup into a hard failure.
//   - the query string is sent byte for byte. The credential is bound to the
//     exact method, path, query and body, so re-encoding it would change the
//     binding and the request would come back as "request body mismatch".
func (c *Client) raw(ctx context.Context, method, path, query string, body []byte, headers map[string]string, timeout time.Duration) (int, []byte, error) {
	u, err := c.apiURL(path)
	if err != nil {
		return 0, nil, err
	}
	if query != "" {
		u += "?" + query
	}

	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	// A caller that needs a shorter life than the client's default gets one
	// here: the delegation credential lives 55s, and an HTTP client that
	// outlives it would report a timeout that looks like a server problem.
	hc := c.HTTP
	if timeout > 0 {
		cp := *c.HTTP
		cp.Timeout = timeout
		hc = &cp
	}

	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, raw, nil
}

// APIPath normalises a caller-supplied path to the form the bastion
// compares against.
//
// core checks `payload['path'] == request.path_info`, and path_info INCLUDES
// the /api/v1 prefix. Signing the friendly relative form made every request
// fail with "request mismatch" — while a hand-written probe that happened to
// use the absolute form worked, which is exactly how the two can disagree
// without either looking wrong.
//
// It is exported because the delegation scheme has to sign the same path the
// transport will send: two implementations of one rule is how they drift.
func APIPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if strings.HasPrefix(p, "/api/v1/") || p == "/api/v1" {
		return p
	}
	return "/api/v1" + p
}

// ValidateAPIPath reports whether a caller-supplied API path stays inside the
// /api/v1 namespace. It rejects dot segments (.. / .), empty interior
// segments (//), backslashes, embedded query/fragment characters (? #), and
// control characters including CR/LF — including when percent-encoded.
//
// APIPath keeps its string signature for API compatibility (callers sign the
// normalised form); the rejection lives at every real boundary: apiURL (used
// by Do/raw/GetBinary/login — for the path portion, a trailing query string
// is allowed and left intact), the resource gateway methods that splice id and
// sub into a path, and delegation signing.
func ValidateAPIPath(p string) error {
	if p == "" {
		return fmt.Errorf("invalid api path: empty")
	}
	if err := validateAPIPathText(p); err != nil {
		return err
	}
	if decoded, err := url.PathUnescape(p); err != nil {
		return fmt.Errorf("invalid api path %q: malformed escape", p)
	} else if decoded != p {
		if err := validateAPIPathText(decoded); err != nil {
			return fmt.Errorf("invalid api path %q: %w", p, err)
		}
	}
	return nil
}

// validateAPIPathText is the shared text-level path validator (also used for
// id and sub segments).
func validateAPIPathText(p string) error {
	if strings.ContainsAny(p, "?#\\") {
		return fmt.Errorf("invalid api path %q: contains query, fragment or backslash", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid api path %q: contains a control character", p)
		}
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("invalid api path %q: contains an empty path segment", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("invalid api path %q: contains a dot path segment", p)
		}
	}
	return nil
}

// apiURL builds the absolute URL of an API path.
//
// The /api/v1 prefix is added when it is missing and left alone when it is
// already there, so a path may be written either way without producing
// /api/v1/api/v1/... — which is what happened when the delegation scheme
// signed the prefixed form and the token path signed the relative one.
//
// Every wire request goes through here, so this is where a traversal path is
// refused before it can leave the /api/v1 prefix.
//
// A path MAY carry a query string (the adhoc gather report reads
// ?asset_id=..., and a list path may already have a query merged by listAll).
// Only the path portion is validated by ValidateAPIPath — a query cannot move
// the path — while the whole string is refused for fragments, backslashes and
// control characters.
func (c *Client) apiURL(path string) (string, error) {
	if err := validateAPIPathQuery(path); err != nil {
		return "", err
	}
	return c.BaseURL + APIPath(path), nil
}

// validateAPIPathQuery validates a wire path that may carry a query string.
//
// It splits at the first '?' and validates the path portion with
// ValidateAPIPath; the query portion stays intact (it is data, not a path).
// The whole string is refused for '#' (fragments), backslashes and control
// characters — including CR/LF — before anything is put on the wire.
func validateAPIPathQuery(p string) error {
	if p == "" {
		return fmt.Errorf("invalid api path: empty")
	}
	pathPart := p
	if i := strings.IndexByte(p, '?'); i >= 0 {
		pathPart = p[:i]
		if strings.ContainsRune(p[i+1:], '#') {
			return fmt.Errorf("invalid api path %q: contains a fragment", p)
		}
	}
	if strings.Contains(p, `\`) {
		return fmt.Errorf("invalid api path %q: contains a backslash", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid api path %q: contains a control character", p)
		}
	}
	return ValidateAPIPath(pathPart)
}

// retryAfter reads the wait the server asked for.
//
// Only the seconds form is honoured; the HTTP-date form is rare enough on
// this bastion that guessing it would be worse than ignoring it.
func retryAfter(resp *http.Response) time.Duration {
	v := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if v == "" {
		return 0
	}
	secs, err := strconv.Atoi(v)
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}
