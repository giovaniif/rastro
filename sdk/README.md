# Connect an app to Rastro

Keep the write token on a trusted server. The dashboard needs a separate read token. Use one Rastro instance for each project. Platforms are `ios`, `android`, `web` and `backend`. Give each app launch a random session UUID. Forward it to the API with a fresh request UUID for each call. Rastro links events across app versions and platforms by these two IDs.

## Browser

Bundle [browser.js](browser.js) with your frontend. Point the adapter at your own authenticated same-origin relay.

```js
const trace = createRastro({
  endpoint: "/telemetry",
  version: "1.0.0",
  routes: ["/api/feed"],
  canSend: () => signedIn
})
const result = await trace.request("/api/feed")
trace.log("info", "feed", "feed.loaded")
```

Set `signedIn` when the browser has an authenticated session and call `trace.flush()`. Pending browser events stay in memory until the relay can accept them. The relay verifies the user's session, applies quotas, accepts only web events with known fields, and forwards the JSON batch to Rastro. Never proxy arbitrary JSON under the write token. The adapter records latency, status, application startup and JavaScript failure classes. It does not patch fetch or capture typed input.

## Go API

Install the [Go package](http.go) with `go get github.com/giovaniif/rastro/sdk`. Wrap JSON endpoints after authentication. Return four empty strings from Select for ignored requests. Validate client UUIDs and use only fixed route templates. The example assumes an authenticated request and an application-defined enqueue function.

```go
trace := sdk.Middleware{
    Select: func(r *http.Request) (string,string,string,string) {
        if r.URL.Path != "/api/feed" { return "","","","" }
        return r.Header.Get("X-Session-ID"),r.Header.Get("X-Request-ID"),"2.1.0","/api/feed"
    },
    Body: func(_ string, body map[string]any) map[string]any {
        out := map[string]any{}
        if page, ok := body["page"].(json.Number); ok { out["page"] = page }
        return out
    },
    Emit: enqueue,
}
handler := trace.Wrap(api)
```

Inside a handler call `sdk.Log(r.Context(), "warn", "cache", "cache.miss")`. Emit receives an sdk.Batch. Send it from a bounded worker to `POST /v1/batches` as JSON using a bearer write token. Avoid instrumenting that endpoint. HTTP request details come from bytes read by the handler. Unread, invalid or oversized bodies are hidden. The middleware caps capture at 8 KiB and only records mapped JSON fields. Sensitive fields and non-allowlisted header values are masked again at ingestion. Supply only technical identifiers. Never pass free-form input, secrets or raw exception messages.

The Go middleware keeps known browser, OS and HTTP library versions from User-Agent. Origin and Referer are limited to the matching request host and scheme. The inspector groups discarded header values separately. Old traces keep only the data captured at the time.

Set `Middleware.ReferenceKey` to a server secret of at least 32 random bytes to correlate forwarded addresses across requests. The middleware replaces IPs with keyed references before calling Emit. Without a key, IPs stay hidden. Use `sdk.Reference(key, "project", id)` for similar opaque IDs inside Body. Use a separate namespace for each type of ID. Key rotation starts a new set of references. Treat these as pseudonymous data and never use them for authentication.

## iOS and Android

Use the same [batch contract](../README.md#collect-a-trace) behind your own authenticated relay. Set X-App-Platform, X-App-Version, X-Session-ID and X-Request-ID. Add a log event with kind `log`, a millisecond timestamp, a level of `debug`, `info`, `warn` or `error`, a component such as `config` and a stable message identifier such as `config.updated`. Include requestId when processing a request. Native crash collection and durable queues are app-specific.

## Feature flags

Open `/flags` with the admin credential. Add a flag and set the ordered rules. Use `/demo/flags` to try it without writing to the database.

- Each rule accepts a group name supplied by your app, custom property conditions and an integer percentage from 0 to 100. A blank group matches every group. All conditions must match. The first matching rule wins, including at 0%. Place any catch-all rule last.
- Properties are typed. Supply strings, booleans or numbers. Missing values never match, even for `neq`. Operators are `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `contains`, `prefix` and `exists`. Group and property names are case-sensitive.
- Use a stable opaque user ID across devices. A SHA-256 bucket over the flag key and user ID keeps the same assignment as percentages change. Each eligible user gets the specified probability, so small groups can differ from the target percentage.
- Fetch `GET /v1/flags` with the server-side read token, decode into `flags.Config` and call `Validate()` before replacing your local snapshot. Rules evaluate locally. User properties never need to leave your application server.
- Alternatively POST a Subject to `/v1/flags/evaluate` with the read token, `X-Rastro-Flags: 1` and JSON. Use the same shape as the Go example. The response contains only boolean results. Never put a Rastro token in an app or use a flag as an authorization check.

```go
// import "github.com/giovaniif/rastro/sdk/flags"
subject := flags.Subject{
    ID: account.ID,
    Groups: []string{"beta", "subscribers"},
    Properties: map[string]any{"plan": "pro", "points": 120, "verified": true},
}
enabled := config.Evaluate(subject)["new-panel"]
```

Admin writes POST the full configuration to `/flags/state` with a separate admin token, `X-Rastro-Flags: 1` and the current revision. A stale revision returns 409. The last 25 encrypted snapshots are retained. Undo republishes the previous snapshot as a new revision.
