# Private online play

Use Docker Compose with an HTTPS reverse proxy that preserves the Host header and WebSocket upgrades. Only the gate should receive traffic. The original standalone Node server has no access gate.

## Setup

Run these commands on a trusted machine. Store the random site secret in a password manager. The generator picks eight random uppercase letters and digits, including at least one of each. Transfer only site_digest to the server. It contains a salted PBKDF2 verifier and a private session signing key. Keep the deployment directory private to the operator because the gate container needs read access to this file.

```sh
umask 077
chmod 700 .
node gate/generate.cjs
chmod 644 site_digest
echo 'PUBLIC_ORIGIN=https://games.example.org' > .env
docker compose up -d --build --wait
```

The default gate listens on loopback port 18085 behind your TLS proxy. Keep caching disabled at the edge. Use HTTPS through to the ingress and verify the origin certificate.

For Dokploy with the external dokploy-network, the redirect-to-https file middleware and letsencrypt resolver, add the following lines to .env before starting. The override removes the loopback port and routes the hostname through Traefik. Use a recent Docker Compose with !override support.

```
SITE_HOST=games.example.org
COMPOSE_FILE=compose.yaml:compose.traefik.yaml
```

## Operations

- Share the secret separately from the room URL. Everyone with it can see the shared lobby. No account is needed.
- The gate accepts up to 30 incorrect submissions per minute across the site. A successful submission sets a secure HTTP-only cookie valid for 30 days from entry, including across gate restarts. Existing sockets can stay open past expiry.
- To revoke access, run the generator from a fresh private directory, replace site_digest with the newly generated file, restore its read permissions and run `docker compose up -d --force-recreate --no-deps gate`. This also disconnects existing sockets and clears sessions. Restarting the game service loses in-memory rooms.
- Run `npm ci --ignore-scripts` then `node gate/smoke.cjs` with the default loopback binding, PUBLIC_ORIGIN=https://localhost:18085 and matching local site_secret. For a pre-DNS test, forward localhost port 18443 over trusted SSH to the ingress port 443 and set SITE_HOST in the test process. This test bypasses certificate verification on loopback only. Verify public TLS separately.
- Run `docker compose down` to remove this stack. The external ingress network is preserved.
