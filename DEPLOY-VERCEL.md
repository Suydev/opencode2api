# Deploying on Vercel

This fork adds a Vercel entrypoint (`cmd/server`) alongside the normal
binary (`cmd/opencode2api`). The upstream server needs two ports, a
`config.json` file, and persistent disk; Vercel provides one port
(`$PORT`), no config file, and a temp-only filesystem, so the wrapper:

- builds `config.json` from environment variables into the temp dir,
- serves the same gateway handler on `$PORT`, with the management WebUI
  mounted on the same port (upstream gives it a second port; the route
  sets don't collide — gateway owns `/v1/*` + `/healthz`, WebUI owns
  `/api/*` + the SPA at `/`),
- warms up before listening: retries the model-catalog refresh until a
  fresh catalog and a healthy proxy are in place (cold-start refresh
  rounds on Vercel routinely fail, and idle instances freeze before the
  next scheduled round).

`vercel.json` builds it with the Go framework preset:

```json
{ "buildCommand": "go build -trimpath -ldflags=\"-s -w\" -o server ./cmd/server", "fluid": true }
```

## Environment variables (set on the Vercel project)

| Variable | Required | Meaning |
|---|---|---|
| `OPENCODE2API_SERVER_KEY` | yes | Local API key clients send as `Authorization: Bearer …` / `x-api-key` |
| `OPENCODE2API_ZEN_KEYS` | no | Comma-separated OpenCode Zen keys |
| `OPENCODE2API_GO_KEYS` | no | Comma-separated OpenCode Zen Go keys |
| `OPENCODE2API_ANONYMOUS` | no | Default `true` — keyless free lane when no Zen/Go keys |
| `OPENCODE2API_PREFER` | no | `go` (default) or `zen` |
| `OPENCODE2API_PROXIES` | no | Default `direct`; comma-separated proxy URLs if needed |
| `OPENCODE2API_WEBUI_PASSWORD` | no | When set (≥10 chars), enables the dashboard at `/` |
| `OPENCODE2API_WEBUI_USERNAME` | no | Dashboard login user, default `admin` |

## Use

```bash
curl https://<your-deployment>.vercel.app/healthz
curl https://<your-deployment>.vercel.app/v1/models -H "Authorization: Bearer <redacted>"
curl https://<your-deployment>.vercel.app/v1/chat/completions \
  -H "Authorization: Bearer <redacted>" -H 'content-type: application/json' \
  -d '{"model":"<model-id>","messages":[{"role":"user","content":"hi"}]}'
```

Anthropic clients use `POST /v1/messages` with `x-api-key: <server key>`.

## Limits to know

- State (model catalog cache, rotation, quota counts) lives in the temp
  dir and resets when the Vercel instance recycles; the catalog simply
  refreshes again.
- Long SSE streams are bounded by the Vercel function duration limit.
- The dashboard is at `/` when `OPENCODE2API_WEBUI_PASSWORD` is set.
  Dashboard sessions are per-instance (in-memory), so a recycled
  instance asks you to log in again.
