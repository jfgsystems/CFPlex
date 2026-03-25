#!/usr/bin/env bash
# scripts/set-secrets.sh
# Run once after deploying to configure all Worker secrets.
# Usage: bash scripts/set-secrets.sh

set -e

echo ""
echo "=== Plex OIDC Bridge — Secret Setup ==="
echo ""

# ── Plex Client ID ────────────────────────────────────────────────────────────
echo "PLEX_CLIENT_ID: A stable UUID that identifies this app to Plex."
echo "  Generate one with: python3 -c \"import uuid; print(uuid.uuid4())\""
printf "Enter PLEX_CLIENT_ID: "
read -r PLEX_CLIENT_ID
echo "$PLEX_CLIENT_ID" | wrangler secret put PLEX_CLIENT_ID

# ── OIDC Client ID ────────────────────────────────────────────────────────────
echo ""
echo "OIDC_CLIENT_ID: The Client ID you will enter in Cloudflare Zero Trust > Settings > Authentication > Add IdP."
printf "Enter OIDC_CLIENT_ID (e.g. plex-bridge): "
read -r OIDC_CLIENT_ID
echo "$OIDC_CLIENT_ID" | wrangler secret put OIDC_CLIENT_ID

# ── OIDC Client Secret ────────────────────────────────────────────────────────
echo ""
echo "OIDC_CLIENT_SECRET: A strong random secret. Must match CF Zero Trust IdP config."
echo "  Generate one: openssl rand -hex 32"
printf "Enter OIDC_CLIENT_SECRET: "
read -rs OIDC_CLIENT_SECRET
echo ""
echo "$OIDC_CLIENT_SECRET" | wrangler secret put OIDC_CLIENT_SECRET

# ── Optional: email allowlist ─────────────────────────────────────────────────
echo ""
printf "Optional — ALLOWED_PLEX_EMAILS (comma-separated, leave blank to allow all Plex users): "
read -r ALLOWED_EMAILS
if [ -n "$ALLOWED_EMAILS" ]; then
  echo "$ALLOWED_EMAILS" | wrangler secret put ALLOWED_PLEX_EMAILS
fi

# ── Optional: Plex server restriction ────────────────────────────────────────
echo ""
printf "Optional — PLEX_SERVER_ID (your server's machineIdentifier, leave blank to skip): "
read -r PLEX_SERVER_ID
if [ -n "$PLEX_SERVER_ID" ]; then
  echo "$PLEX_SERVER_ID" | wrangler secret put PLEX_SERVER_ID
fi

echo ""
echo "✅  All secrets set. Deploy with: npm run deploy"
