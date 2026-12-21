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

## iOS and Android

Use the same [batch contract](../README.md#collect-a-trace) behind your own authenticated relay. Set X-App-Platform, X-App-Version, X-Session-ID and X-Request-ID. Add a log event with kind `log`, a millisecond timestamp, a level of `debug`, `info`, `warn` or `error`, a component such as `config` and a stable message identifier such as `config.updated`. Include requestId when processing a request. Native crash collection and durable queues are app-specific.
