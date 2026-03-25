# Plex → Cloudflare Zero Trust OIDC Bridge

A Cloudflare Worker that acts as an OpenID Connect (OIDC) Identity Provider,
using Plex as the upstream authentication source. This lets you protect any
Cloudflare Access application with Plex login — without Cloudflare natively
supporting Plex.

---

## How it works

```
User → CF Zero Trust → /authorize (Worker)
                           ↓
                    Plex OAuth (plex.tv)
                           ↓
                    User logs in to Plex
                           ↓
                    /callback (Worker)
                    – validates Plex token
                    – checks access rules
                    – issues OIDC code
                           ↓
                    CF Zero Trust /token
                    – Worker issues id_token + access_token (RS256 JWTs)
                           ↓
                    CF Access grants session
```

The Worker implements:
- `GET  /.well-known/openid-configuration` — OIDC discovery
- `GET  /.well-known/jwks.json`            — RSA public key (auto-generated, stored in KV)
- `GET  /authorize`                        — Starts Plex PIN flow, redirects user to Plex
- `GET  /callback`                         — Plex redirects here after auth; issues OIDC code
- `GET  /poll`                             — Polling endpoint for the waiting page
- `POST /token`                            — Exchanges code for id_token + access_token
- `GET  /userinfo`                         — Returns OIDC claims from access token

---

## Prerequisites

- A Cloudflare account with **Zero Trust** enabled (free tier works)
- `wrangler` CLI installed: `npm i -g wrangler`
- Node.js 18+

---

## Setup

### 1. Clone & install

```bash
git clone <this-repo>
cd plex-cf-oidc
npm install
```

### 2. Create the KV namespace

```bash
npm run kv:create
# Also create a preview namespace:
wrangler kv:namespace create OIDC_KV --preview
```

Copy both IDs into `wrangler.toml`:

```toml
[[kv_namespaces]]
binding = "OIDC_KV"
id      = "<id from above>"
preview_id = "<preview id from above>"
```

### 3. Set your Worker URL

Edit `wrangler.toml`:

```toml
[vars]
WORKER_URL = "https://plex-oidc-bridge.YOUR_SUBDOMAIN.workers.dev"
```

> If you use a custom domain, put that here instead. This value becomes the
> OIDC **issuer** — it must exactly match what you register in CF Zero Trust.

### 4. Deploy (first time, to get your URL)

```bash
npm run deploy
```

### 5. Set secrets

```bash
bash scripts/set-secrets.sh
```

You'll be prompted for:

| Secret | Description |
|--------|-------------|
| `PLEX_CLIENT_ID` | A UUID you generate — identifies this app to Plex. Run `python3 -c "import uuid; print(uuid.uuid4())"` |
| `OIDC_CLIENT_ID` | Any string (e.g. `plex-bridge`) — you'll enter this in CF Zero Trust |
| `OIDC_CLIENT_SECRET` | A strong random secret — you'll enter this in CF Zero Trust. Run `openssl rand -hex 32` |
| `ALLOWED_PLEX_EMAILS` | *(optional)* Comma-separated email allowlist |
| `PLEX_SERVER_ID` | *(optional)* Your Plex server's `machineIdentifier` — restricts to server members |

### 6. Deploy again (with secrets)

```bash
npm run deploy
```

### 7. Verify the OIDC discovery endpoint

```bash
curl https://plex-oidc-bridge.YOUR_SUBDOMAIN.workers.dev/.well-known/openid-configuration
```

You should get a JSON document with `issuer`, `authorization_endpoint`, etc.

---

## Cloudflare Zero Trust configuration

### Add the IdP

1. Go to **Zero Trust → Settings → Authentication**
2. Click **Add new** → **OpenID Connect**
3. Fill in:

| Field | Value |
|-------|-------|
| Name | `Plex` |
| App ID (Client ID) | The `OIDC_CLIENT_ID` you set in step 5 |
| Client Secret | The `OIDC_CLIENT_SECRET` you set in step 5 |
| Auth URL | `https://plex-oidc-bridge.YOUR_SUBDOMAIN.workers.dev/authorize` |
| Token URL | `https://plex-oidc-bridge.YOUR_SUBDOMAIN.workers.dev/token` |
| Certificate URL | `https://plex-oidc-bridge.YOUR_SUBDOMAIN.workers.dev/.well-known/jwks.json` |

4. Click **Save** then **Test** — it should redirect you through Plex and succeed.

### Create an Access Application

1. Go to **Zero Trust → Access → Applications → Add an application**
2. Choose **Self-hosted**
3. Set your domain/subdomain
4. Under **Authentication**, select `Plex` as the IdP
5. Create a policy — for example, **Allow** where **Email** matches your domain,
   or use the `plex_subscription` custom claim if you want to gate on Plex Pass.

### Using custom claims in policies

The bridge injects these extra claims into the JWT:

| Claim | Type | Description |
|-------|------|-------------|
| `plex_subscription` | boolean | Whether the user has an active Plex Pass |
| `plex_home_admin` | boolean | Whether the user is the Plex Home admin |

In CF Access policies, these appear under **Custom OIDC Claims**.

---

## Access restriction options

### Option A — Email allowlist (simplest)

Set `ALLOWED_PLEX_EMAILS` to a comma-separated list:

```
wrangler secret put ALLOWED_PLEX_EMAILS
# enter: alice@example.com,bob@example.com
```

### Option B — Plex server membership

Set `PLEX_SERVER_ID` to your server's `machineIdentifier`:

```bash
# Find it:
curl -H "X-Plex-Token: YOUR_PLEX_TOKEN" https://plex.tv/api/v2/resources \
  | python3 -m json.tool | grep machineIdentifier

wrangler secret put PLEX_SERVER_ID
```

Users who don't have access to your server will be denied.

### Option C — CF Access policy (most flexible)

Leave the Worker open to all Plex users, then apply restrictions in the CF Access
policy using email or custom claim conditions.

---

## Local development

```bash
wrangler dev
```

The worker runs at `http://localhost:8787`. You'll need to temporarily update
`WORKER_URL` to your tunnel URL (e.g. via `cloudflared tunnel`) since Plex will
redirect back to that URL.

---

## Security notes

- The RSA keypair is auto-generated on first request and stored in KV. To rotate
  keys, delete the `rsa_private_jwk` entry from KV — the next request will
  generate a new one (existing CF sessions will remain valid until they expire).
- Authorization codes expire after **2 minutes**.
- Auth sessions (pending Plex PIN) expire after **10 minutes**.
- PKCE (`S256`) is fully supported and will be used automatically by CF Zero Trust.
- Client credentials are validated on every `/token` request.
- The Worker does **not** store Plex tokens after the code exchange — only the
  derived OIDC JWT claims are retained in the issued tokens.

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| Discovery endpoint 500 | Check `WORKER_URL` is set correctly in `wrangler.toml` |
| "Invalid client" on /token | `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` mismatch with CF config |
| Stuck on waiting page | Plex PIN flow not completing — check `PLEX_CLIENT_ID` is a valid UUID |
| Access denied after Plex login | Check `ALLOWED_PLEX_EMAILS` or `PLEX_SERVER_ID` settings |
| CF Test IdP shows error | Ensure `WORKER_URL` matches the URL CF is calling exactly (no trailing slash) |
