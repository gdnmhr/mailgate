# mailgate

Mailgate keeps email addresses off static websites. A page holds only a random address ID. To get the address, a visitor's browser must first solve a [Cap](https://capjs.js.org) proof-of-work challenge.

```
browser ── Cap.solve() ─────────────────────► Cap Standalone
browser ── POST /email {token, id} ─────────► mailgate ── siteverify ──► Cap Standalone
browser ◄─ {"email": "..."} ───────────────── (only if the token is valid and the id is known)
```

- Cap tokens are single-use, so each address lookup costs one solved challenge.
- An unknown ID gets the same `403` as a failed verification, so IDs can't be enumerated cheaply.
- Mailgate uses only the Go standard library. It ships as a distroless, non-root image and has a read-only config file.

## API

`POST /email` with `Content-Type: application/json`:

```json
{ "token": "<cap token>", "id": "<address id>" }
```

| Status | Meaning |
| --- | --- |
| `200` | Success. Body: `{"email": "user@example.org"}` |
| `400` | The request is malformed. |
| `403` | The origin isn't allowed, the token is invalid or already used, or the ID is unknown. |
| `405` | The method isn't `POST` or `OPTIONS`. |
| `415` | The content type isn't JSON. |
| `429` | The client hit the rate limit (per IP, default 5 per minute). |

CORS: only the origins listed in `ALLOWED_ORIGINS` get an `Access-Control-Allow-Origin` header, and requests from any other origin are rejected.

## Configuration

| Env var | Default | Description |
| --- | --- | --- |
| `CAP_VERIFY_URL` | (required) | The siteverify URL of the site key, e.g. `http://cap:3000/<site_key>/siteverify` |
| `CAP_SECRET` | (required) | The secret of that site key |
| `ALLOWED_ORIGINS` | (required) | Allowed origins, comma-separated and exact-match, e.g. `https://example.org` |
| `ADDRESSES_FILE` | `/config/addresses.json` | Path to the ID → address mapping |
| `LISTEN` | `:8080` | Listen address |
| `RATE_PER_MIN` | `5` | Requests per minute per client IP; this is also the burst size |

The address file is a flat JSON object:

```json
{ "3f9c1e0b7a6d4c2e9f1a0b3c5d7e9f11": "someone@example.org" }
```

- IDs must match `^[A-Za-z0-9_-]{16,64}$`. To generate one, run `openssl rand -hex 16`.
- Values must be bare addresses with no display name.
- If the file is invalid, mailgate refuses to start.
- To reload the file after editing it, run `docker kill -s HUP mailgate` (or restart the container). If the new file is invalid, mailgate keeps the old mapping.

The client IP used for rate limiting is the right-most `X-Forwarded-For` entry, but only when the request comes from a private or loopback address, which is the reverse proxy. For any other peer, mailgate ignores the header.

## Deployment (alongside Cap Standalone and Caddy)

1. In the Cap dashboard, create a site key for the website. Keep the difficulty low if the challenge runs on every page load.
2. Create the mapping file and secrets on the VM:
   ```sh
   mkdir -p mailgate
   cp addresses.example.json mailgate/addresses.json   # edit it
   sudo chown root:65532 mailgate/addresses.json && sudo chmod 640 mailgate/addresses.json
   printf 'CAP_SITE_KEY=...\nCAP_SECRET=...\n' >> .env && chmod 600 .env
   ```
3. Add the service from [`compose.example.yml`](compose.example.yml) and the route from [`Caddyfile.example`](Caddyfile.example). Then run `docker compose up -d mailgate` and reload Caddy.

## Client example

This example uses the Cap widget served by Cap Standalone (`<script src="https://cap.example.org/assets/widget.js">`):

```js
const { token } = await new Cap({ apiEndpoint: "https://cap.example.org/<site_key>/" }).solve();
const res = await fetch("https://cap.example.org/email", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ token, id: "<address id>" }),
});
const { email } = await res.json();
```

## Image

Pushes to `main` and `v*` tags publish a multi-arch image (`linux/amd64`, `linux/arm64`) to Docker Hub as `gdnmhr/mailgate`. The tags are `latest`, `sha-<short>` and, for releases, `X.Y.Z` / `X.Y`.

The workflow needs a repository variable `DOCKERHUB_USERNAME` and a repository secret `DOCKERHUB_TOKEN`. The secret is a Docker Hub access token with Read & Write scope.

## Development

```sh
go vet ./... && go test -race ./...
docker build -t mailgate .
```
