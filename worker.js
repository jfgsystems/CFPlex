/**
 * Plex → Cloudflare Zero Trust OIDC Bridge
 * Cloudflare Worker
 *
 * Implements a minimal OpenID Connect Provider that uses Plex OAuth
 * as the upstream identity source. CF Zero Trust talks OIDC to this
 * worker; this worker talks Plex OAuth to plex.tv.
 *
 * Endpoints exposed:
 *   GET  /.well-known/openid-configuration   OIDC discovery
 *   GET  /.well-known/jwks.json              Public keys
 *   GET  /authorize                          Start Plex OAuth flow
 *   POST /token                              Exchange code for tokens
 *   GET  /userinfo                           Return claims from access token
 *   GET  /callback                           Plex OAuth callback
 */

import { generateKeyPair, exportJWK, importJWK, SignJWT, jwtVerify } from 'jose';

// ─── Helpers ────────────────────────────────────────────────────────────────

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      ...extraHeaders,
    },
  });
}

function errorResponse(error, description, status = 400) {
  return jsonResponse({ error, error_description: description }, status);
}

function base64url(str) {
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function generateState() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
}

// ─── KV / Key Management ────────────────────────────────────────────────────

/**
 * Get (or lazily generate) the RSA keypair stored in KV.
 * We store the private JWK in KV; the public JWK is derived from it.
 */
async function getOrCreateKeyPair(env) {
  const stored = await env.OIDC_KV.get('rsa_private_jwk');
  if (stored) {
    const privateJWK = JSON.parse(stored);
    const privateKey = await importJWK(privateJWK, 'RS256');
    // Reconstruct public JWK by stripping private fields
    const publicJWK = { ...privateJWK };
    delete publicJWK.d;
    delete publicJWK.p;
    delete publicJWK.q;
    delete publicJWK.dp;
    delete publicJWK.dq;
    delete publicJWK.qi;
    const publicKey = await importJWK(publicJWK, 'RS256');
    return { privateKey, publicKey, publicJWK };
  }

  // Generate fresh keypair
  const { privateKey, publicKey } = await generateKeyPair('RS256', {
    modulusLength: 2048,
    extractable: true,
  });

  const privateJWK = await exportJWK(privateKey);
  privateJWK.kid = generateState().slice(0, 16);
  privateJWK.use = 'sig';
  privateJWK.alg = 'RS256';

  await env.OIDC_KV.put('rsa_private_jwk', JSON.stringify(privateJWK));

  const publicJWK = { ...privateJWK };
  delete publicJWK.d;
  delete publicJWK.p;
  delete publicJWK.q;
  delete publicJWK.dp;
  delete publicJWK.dq;
  delete publicJWK.qi;
  const publicKeyImported = await importJWK(publicJWK, 'RS256');

  return { privateKey, publicKey: publicKeyImported, publicJWK };
}

// ─── Plex OAuth ──────────────────────────────────────────────────────────────

const PLEX_PRODUCT = 'CF-OIDC-Bridge';
const PLEX_API = 'https://plex.tv';

/**
 * Step 1 – Request a Plex PIN (short-lived, polls for auth)
 */
async function requestPlexPin(env) {
  const resp = await fetch(`${PLEX_API}/api/v2/pins`, {
    method: 'POST',
    headers: {
      'X-Plex-Product': PLEX_PRODUCT,
      'X-Plex-Client-Identifier': env.PLEX_CLIENT_ID,
      'X-Plex-Version': '1.0',
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ strong: true }),
  });

  if (!resp.ok) {
    throw new Error(`Plex PIN request failed: ${resp.status}`);
  }
  return resp.json(); // { id, code, expiresAt, ... }
}

/**
 * Step 2 – Build the Plex auth URL the user visits
 */
function buildPlexAuthUrl(pin, callbackUrl, env) {
  const params = new URLSearchParams({
    clientID: env.PLEX_CLIENT_ID,
    code: pin.code,
    'context[device][product]': PLEX_PRODUCT,
    forwardUrl: callbackUrl,
  });
  return `https://app.plex.tv/auth#?${params}`;
}

/**
 * Step 3 – Poll/check if the PIN has been claimed
 */
async function checkPlexPin(pinId, env) {
  const resp = await fetch(`${PLEX_API}/api/v2/pins/${pinId}`, {
    headers: {
      'X-Plex-Product': PLEX_PRODUCT,
      'X-Plex-Client-Identifier': env.PLEX_CLIENT_ID,
      Accept: 'application/json',
    },
  });

  if (!resp.ok) return null;
  const pin = await resp.json();
  return pin.authToken || null; // null until user authenticates
}

/**
 * Step 4 – Fetch Plex user info from auth token
 */
async function fetchPlexUser(authToken) {
  const resp = await fetch(`${PLEX_API}/api/v2/user`, {
    headers: {
      'X-Plex-Token': authToken,
      Accept: 'application/json',
    },
  });

  if (!resp.ok) throw new Error(`Plex user fetch failed: ${resp.status}`);
  return resp.json();
}

// ─── Optional: Plex Home / Server restriction ─────────────────────────────

/**
 * If ALLOWED_PLEX_EMAILS or PLEX_SERVER_ID is configured,
 * validate the authenticated user against those allowlists.
 */
async function validatePlexAccess(plexUser, authToken, env) {
  // Email allowlist check
  if (env.ALLOWED_PLEX_EMAILS) {
    const allowed = env.ALLOWED_PLEX_EMAILS.split(',').map(e => e.trim().toLowerCase());
    if (!allowed.includes(plexUser.email.toLowerCase())) {
      return { allowed: false, reason: 'Email not on allowlist' };
    }
  }

  // Plex server membership check (user must have access to your server)
  if (env.PLEX_SERVER_ID) {
    try {
      const resp = await fetch(`${PLEX_API}/api/v2/resources`, {
        headers: {
          'X-Plex-Token': authToken,
          Accept: 'application/json',
        },
      });
      if (resp.ok) {
        const resources = await resp.json();
        const hasAccess = resources.some(r => r.clientIdentifier === env.PLEX_SERVER_ID);
        if (!hasAccess) {
          return { allowed: false, reason: 'Not a member of required Plex server' };
        }
      }
    } catch (_) {
      // Non-fatal – skip server check on error
    }
  }

  return { allowed: true };
}

// ─── OIDC Token Issuance ─────────────────────────────────────────────────────

async function issueTokens(plexUser, clientId, nonce, env, keys) {
  const now = Math.floor(Date.now() / 1000);
  const issuer = env.WORKER_URL;

  const claims = {
    // Standard OIDC
    sub: String(plexUser.id),
    email: plexUser.email,
    email_verified: plexUser.confirmed ?? true,
    name: plexUser.title || plexUser.username,
    preferred_username: plexUser.username,
    picture: plexUser.thumb,
    // Plex extras (available as custom claims in CF policies)
    'plex_subscription': plexUser.subscriptionActive ?? false,
    'plex_home_admin': plexUser.homeAdmin ?? false,
  };

  const idToken = await new SignJWT({ ...claims, nonce: nonce || undefined })
    .setProtectedHeader({ alg: 'RS256', kid: keys.publicJWK.kid })
    .setIssuer(issuer)
    .setAudience(clientId)
    .setIssuedAt(now)
    .setExpirationTime(now + 3600)
    .sign(keys.privateKey);

  // Access token – opaque enough for /userinfo but signed so we can verify
  const accessToken = await new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: keys.publicJWK.kid })
    .setIssuer(issuer)
    .setAudience(issuer) // audience is self for introspection
    .setIssuedAt(now)
    .setExpirationTime(now + 3600)
    .sign(keys.privateKey);

  return { idToken, accessToken };
}

// ─── Route Handlers ──────────────────────────────────────────────────────────

async function handleDiscovery(request, env) {
  const base = env.WORKER_URL;
  return jsonResponse({
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    userinfo_endpoint: `${base}/userinfo`,
    jwks_uri: `${base}/.well-known/jwks.json`,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    scopes_supported: ['openid', 'email', 'profile'],
    token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
    claims_supported: ['sub', 'email', 'email_verified', 'name', 'preferred_username', 'picture'],
    code_challenge_methods_supported: ['S256', 'plain'],
  });
}

async function handleJWKS(request, env) {
  const keys = await getOrCreateKeyPair(env);
  return jsonResponse({ keys: [keys.publicJWK] });
}

/**
 * /authorize  – Start the Plex OAuth dance
 *
 * CF Zero Trust will send:
 *   response_type=code
 *   client_id=<configured>
 *   redirect_uri=<CF callback>
 *   scope=openid email profile
 *   state=<opaque>
 *   nonce=<opaque>
 *   code_challenge + code_challenge_method (PKCE, optional)
 */
async function handleAuthorize(request, env) {
  const url = new URL(request.url);
  const params = url.searchParams;

  const redirectUri = params.get('redirect_uri');
  const state = params.get('state');
  const nonce = params.get('nonce');
  const clientId = params.get('client_id');
  const scope = params.get('scope') || 'openid';
  const codeChallenge = params.get('code_challenge');
  const codeChallengeMethod = params.get('code_challenge_method');

  if (!redirectUri || !state || !clientId) {
    return errorResponse('invalid_request', 'Missing required parameters');
  }

  // Validate client_id
  if (clientId !== env.OIDC_CLIENT_ID) {
    return errorResponse('unauthorized_client', 'Unknown client_id', 401);
  }

  // Request a Plex PIN
  let pin;
  try {
    pin = await requestPlexPin(env);
  } catch (e) {
    return errorResponse('server_error', e.message, 500);
  }

  // The callback URL Plex will redirect to after auth
  const callbackUrl = `${env.WORKER_URL}/callback`;

  // Store the pending auth session in KV (TTL: 10 minutes)
  const sessionId = generateState();
  const session = {
    pinId: pin.id,
    pinCode: pin.code,
    redirectUri,
    state,
    nonce,
    clientId,
    scope,
    codeChallenge,
    codeChallengeMethod,
  };
  await env.OIDC_KV.put(`session:${sessionId}`, JSON.stringify(session), {
    expirationTtl: 600,
  });

  // Redirect user to Plex
  const plexUrl = buildPlexAuthUrl(pin, `${callbackUrl}?session=${sessionId}`, env);
  return Response.redirect(plexUrl, 302);
}

/**
 * /callback – Plex redirects here after user authenticates
 */
async function handleCallback(request, env) {
  const url = new URL(request.url);
  const sessionId = url.searchParams.get('session');

  if (!sessionId) {
    return new Response('Missing session parameter', { status: 400 });
  }

  const sessionRaw = await env.OIDC_KV.get(`session:${sessionId}`);
  if (!sessionRaw) {
    return new Response('Session expired or not found', { status: 400 });
  }

  const session = JSON.parse(sessionRaw);

  // Poll Plex to see if the PIN has been redeemed
  let authToken = null;
  for (let i = 0; i < 3; i++) {
    authToken = await checkPlexPin(session.pinId, env);
    if (authToken) break;
    await new Promise(r => setTimeout(r, 1000));
  }

  if (!authToken) {
    // Plex auth not completed yet – show a waiting page that polls
    return new Response(waitingPage(sessionId, session.redirectUri, session.state), {
      headers: { 'Content-Type': 'text/html' },
    });
  }

  return await finalizeCallback(sessionId, session, authToken, env);
}

/**
 * Called once we have a Plex authToken – validate, store code, redirect to CF
 */
async function finalizeCallback(sessionId, session, authToken, env) {
  // Fetch Plex user
  let plexUser;
  try {
    plexUser = await fetchPlexUser(authToken);
  } catch (e) {
    return new Response(`Failed to fetch Plex user: ${e.message}`, { status: 500 });
  }

  // Access validation (allowlists, server membership, etc.)
  const { allowed, reason } = await validatePlexAccess(plexUser, authToken, env);
  if (!allowed) {
    const deniedUrl = new URL(session.redirectUri);
    deniedUrl.searchParams.set('error', 'access_denied');
    deniedUrl.searchParams.set('error_description', reason);
    deniedUrl.searchParams.set('state', session.state);
    return Response.redirect(deniedUrl.toString(), 302);
  }

  // Generate a short-lived authorization code
  const code = generateState();
  const codeData = {
    plexUser,
    authToken,
    clientId: session.clientId,
    redirectUri: session.redirectUri,
    nonce: session.nonce,
    codeChallenge: session.codeChallenge,
    codeChallengeMethod: session.codeChallengeMethod,
  };

  await env.OIDC_KV.put(`code:${code}`, JSON.stringify(codeData), {
    expirationTtl: 120, // codes expire in 2 minutes
  });

  // Clean up session
  await env.OIDC_KV.delete(`session:${sessionId}`);

  // Redirect back to CF Zero Trust with the code
  const callbackUrl = new URL(session.redirectUri);
  callbackUrl.searchParams.set('code', code);
  callbackUrl.searchParams.set('state', session.state);

  return Response.redirect(callbackUrl.toString(), 302);
}

/**
 * /poll – AJAX endpoint called by the waiting page
 */
async function handlePoll(request, env) {
  const url = new URL(request.url);
  const sessionId = url.searchParams.get('session');
  if (!sessionId) return jsonResponse({ status: 'error' });

  const sessionRaw = await env.OIDC_KV.get(`session:${sessionId}`);
  if (!sessionRaw) return jsonResponse({ status: 'expired' });

  const session = JSON.parse(sessionRaw);
  const authToken = await checkPlexPin(session.pinId, env);

  if (!authToken) return jsonResponse({ status: 'pending' });

  // Finalize in background — return a redirect URL to the client
  const result = await finalizeCallback(sessionId, session, authToken, env);
  if (result.status === 302) {
    return jsonResponse({ status: 'done', redirect: result.headers.get('Location') });
  }
  return jsonResponse({ status: 'error' });
}

/**
 * /token – Exchange authorization code for tokens
 *
 * CF Zero Trust will POST here with:
 *   grant_type=authorization_code
 *   code=<code>
 *   redirect_uri=<same as /authorize>
 *   client_id + client_secret (or basic auth)
 */
async function handleToken(request, env) {
  if (request.method !== 'POST') {
    return errorResponse('invalid_request', 'POST required', 405);
  }

  const body = await request.formData().catch(() => null);
  if (!body) return errorResponse('invalid_request', 'Expected application/x-www-form-urlencoded');

  const grantType = body.get('grant_type');
  const code = body.get('code');
  const redirectUri = body.get('redirect_uri');
  const clientId = body.get('client_id');
  const clientSecret = body.get('client_secret');
  const codeVerifier = body.get('code_verifier');

  // Also support HTTP Basic auth
  let resolvedClientId = clientId;
  let resolvedClientSecret = clientSecret;
  const authHeader = request.headers.get('Authorization');
  if (authHeader?.startsWith('Basic ')) {
    const decoded = atob(authHeader.slice(6));
    const [id, secret] = decoded.split(':');
    resolvedClientId = resolvedClientId || id;
    resolvedClientSecret = resolvedClientSecret || secret;
  }

  if (grantType !== 'authorization_code') {
    return errorResponse('unsupported_grant_type', 'Only authorization_code is supported');
  }

  if (!code) return errorResponse('invalid_request', 'Missing code');

  // Validate client credentials
  if (resolvedClientId !== env.OIDC_CLIENT_ID || resolvedClientSecret !== env.OIDC_CLIENT_SECRET) {
    return errorResponse('invalid_client', 'Invalid client credentials', 401);
  }

  // Look up the code
  const codeRaw = await env.OIDC_KV.get(`code:${code}`);
  if (!codeRaw) return errorResponse('invalid_grant', 'Code not found or expired');

  const codeData = JSON.parse(codeRaw);
  await env.OIDC_KV.delete(`code:${code}`);

  // Validate redirect_uri
  if (codeData.redirectUri !== redirectUri) {
    return errorResponse('invalid_grant', 'redirect_uri mismatch');
  }

  // PKCE verification
  if (codeData.codeChallenge) {
    if (!codeVerifier) return errorResponse('invalid_grant', 'Missing code_verifier');
    let computedChallenge;
    if (codeData.codeChallengeMethod === 'S256') {
      const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(codeVerifier));
      computedChallenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
        .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    } else {
      computedChallenge = codeVerifier;
    }
    if (computedChallenge !== codeData.codeChallenge) {
      return errorResponse('invalid_grant', 'PKCE verification failed');
    }
  }

  // Issue tokens
  const keys = await getOrCreateKeyPair(env);
  const { idToken, accessToken } = await issueTokens(
    codeData.plexUser,
    codeData.clientId,
    codeData.nonce,
    env,
    keys,
  );

  return jsonResponse({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: 3600,
    id_token: idToken,
    scope: 'openid email profile',
  });
}

/**
 * /userinfo – Return user claims from a Bearer access token
 */
async function handleUserInfo(request, env) {
  const authHeader = request.headers.get('Authorization');
  if (!authHeader?.startsWith('Bearer ')) {
    return errorResponse('invalid_token', 'Missing Bearer token', 401);
  }
  const token = authHeader.slice(7);

  const keys = await getOrCreateKeyPair(env);
  let payload;
  try {
    const result = await jwtVerify(token, keys.publicKey, {
      issuer: env.WORKER_URL,
      audience: env.WORKER_URL,
    });
    payload = result.payload;
  } catch (e) {
    return errorResponse('invalid_token', 'Token verification failed', 401);
  }

  // Return standard OIDC claims
  const claims = {
    sub: payload.sub,
    email: payload.email,
    email_verified: payload.email_verified,
    name: payload.name,
    preferred_username: payload.preferred_username,
    picture: payload.picture,
    plex_subscription: payload.plex_subscription,
    plex_home_admin: payload.plex_home_admin,
  };

  return jsonResponse(claims);
}

// ─── Waiting Page ─────────────────────────────────────────────────────────────

function waitingPage(sessionId, redirectUri, state) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Authenticating with Plex…</title>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;600&display=swap');
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #1a1a1a;
      font-family: 'DM Sans', sans-serif;
      color: #fff;
    }
    .card {
      text-align: center;
      max-width: 420px;
      padding: 2.5rem 2rem;
    }
    .logo {
      width: 56px;
      height: 56px;
      background: #e5a00d;
      border-radius: 12px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 2rem;
      margin-bottom: 1.5rem;
    }
    h1 { font-size: 1.4rem; font-weight: 600; margin-bottom: 0.75rem; }
    p { color: #888; font-size: 0.95rem; line-height: 1.6; margin-bottom: 2rem; }
    .spinner {
      width: 36px; height: 36px;
      border: 3px solid #333;
      border-top-color: #e5a00d;
      border-radius: 50%;
      animation: spin 0.8s linear infinite;
      margin: 0 auto 1.5rem;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    .status { font-size: 0.85rem; color: #666; }
  </style>
</head>
<body>
  <div class="card">
    <div class="logo">▶</div>
    <h1>Waiting for Plex</h1>
    <p>Complete sign-in in the Plex window that opened. This page will redirect automatically.</p>
    <div class="spinner"></div>
    <div class="status" id="status">Checking authentication status…</div>
  </div>
  <script>
    let attempts = 0;
    const max = 60; // 2 minutes
    async function poll() {
      if (attempts++ > max) {
        document.getElementById('status').textContent = 'Timed out. Please refresh and try again.';
        return;
      }
      try {
        const r = await fetch('/poll?session=${sessionId}');
        const data = await r.json();
        if (data.status === 'done' && data.redirect) {
          document.getElementById('status').textContent = 'Authenticated! Redirecting…';
          window.location.href = data.redirect;
          return;
        }
        if (data.status === 'expired') {
          document.getElementById('status').textContent = 'Session expired. Please try again.';
          return;
        }
      } catch (_) {}
      setTimeout(poll, 2000);
    }
    poll();
  </script>
</body>
</html>`;
}

// ─── Main Fetch Handler ───────────────────────────────────────────────────────

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        },
      });
    }

    try {
      if (path === '/.well-known/openid-configuration') return handleDiscovery(request, env);
      if (path === '/.well-known/jwks.json') return handleJWKS(request, env);
      if (path === '/authorize') return handleAuthorize(request, env);
      if (path === '/callback') return handleCallback(request, env);
      if (path === '/poll') return handlePoll(request, env);
      if (path === '/token') return handleToken(request, env);
      if (path === '/userinfo') return handleUserInfo(request, env);

      return new Response('Not found', { status: 404 });
    } catch (err) {
      console.error('Unhandled error:', err);
      return errorResponse('server_error', err.message, 500);
    }
  },
};
