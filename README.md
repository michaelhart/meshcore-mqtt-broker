# meshcore-mqtt-broker

A WebSocket-based MQTT broker with MeshCore public key authentication.

## Features

- **WebSocket MQTT**: Uses MQTT over WebSockets (not MQTT over TCP protocol)
- **Public Key Authentication**: Clients authenticate using their MeshCore public keys
- **Topic Authorization**: Controls access to meshcore/* topics

## Authentication

### Username Format
```
v1_{UPPERCASE_PUBLIC_KEY}
```

Example: `v1_7E7662676F7F0850A8A355BAAFBFC1EB7B4174C340442D7D7161C9474A2C9400`

### Password Format
The password is a JWT-style authentication token signed with your MeshCore Ed25519 private key using orlp/ed25519, which is used in the MeshCore firmware and in the `@michaelhart/meshcore-decoder` library's `createAuthToken` function.

```javascript
import { createAuthToken } from '@michaelhart/meshcore-decoder';

const privateKey = 'YOUR_64_BYTE_PRIVATE_KEY_HEX'; // MeshCore format
const publicKey = 'YOUR_32_BYTE_PUBLIC_KEY_HEX';

const password = await createAuthToken(
  {
    publicKey: publicKey,
    aud: 'mqtt.yourdomain.com', // Must match AUTH_EXPECTED_AUDIENCE in .env
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600 // 1 hour. Required, at most 7 days after iat
  },
  privateKey,
  publicKey
);
```

The token format is: `header.payload.signature` where the signature is verified using Ed25519.

## Configuration

All configuration is done via environment variables in a `.env` file.

Copy `.env.example` to `.env` and configure:

```bash
cp .env.example .env
```

Edit `.env`:

```bash
# MQTT Server Settings
MQTT_WS_PORT=8883
MQTT_HOST=0.0.0.0

# Authentication Settings
# Expected audience claim in JWT tokens (leave empty to skip validation)
AUTH_EXPECTED_AUDIENCE=mqtt.yourdomain.com

# Subscribe-Only Users (read-only monitoring accounts)
# Format: SUBSCRIBER_N=username:password:role:maxConnections:regions
# Role: 1=admin (full access + delete + PII), 2=full_access (no filtering), 3=limited (filtered)
# Add as many as you need by incrementing the number
SUBSCRIBER_1=admin:your-secure-password-here:1
SUBSCRIBER_2=viewer:another-secure-password:2
SUBSCRIBER_3=monitor:yet-another-password:3
SUBSCRIBER_4=regional:one-more-password:2:D:SEA,PDX
```

**Subscribe-only users** can read messages but cannot publish. They're useful for monitoring, debugging, and administrative dashboards.

**Subscriber Roles**:
- **Role 1 (Admin)**: Full access including `/internal` topics (contains PII), `$SYS/*` system topics (including connected subscriber session and byte counters on `$SYS/broker/subscribers`), and ability to delete retained messages
- **Role 2 (Full Access)**: Access to all public topics with no data filtering, cannot access `/internal` or `$SYS/*`
- **Role 3 (Limited)**: Access to public topics only with sensitive data filtered (SNR, RSSI, score, stats, model, firmware_version removed from messages)

**Regions**: The optional fifth field lists the IATA codes a subscriber receives messages from. Without it, a subscriber receives every region. Wildcard subscriptions such as `meshcore/#` are accepted and deliver only the listed regions. Role 1 always receives every region.

**Managed subscribers**: Instead of editing `SUBSCRIBER_N`, an admin (role 1) can publish the full list of subscribers to `$SYS/broker/subscribers/set`:

```json
{
  "version": "42",
  "subscribers": [
    {
      "username": "viewer",
      "passwords": ["<salt>:<hex SHA-256 of salt + password>"],
      "role": 2,
      "maxConnections": 2,
      "allow": ["meshcore/+/+/status", "meshcore/{SEA,PDX}/+/packets"],
      "deny": []
    }
  ]
}
```

- `allow` and `deny` are topic filters, where a level can also be a list such as `{SEA,PDX}`. A subscriber receives what `allow` matches and `deny` does not.
- The list replaces every `SUBSCRIBER_N` entry except role 1, and applies to open connections right away. An invalid list is refused as a whole.
- Any of the `passwords` works, so a new one can overlap with the old one. With none, the subscriber cannot log in. Use long random passwords.
- `$SYS/broker/subscribers` reports the `version` in use, and why the last list was refused.
- The list is kept in `SUBSCRIBERS_PATH` (default `/data/subscribers.json`) for the next start. Publish an empty message to go back to `SUBSCRIBER_N`.

**Sessions**: The broker carries a live feed. Every session is a clean session, so nothing is queued for clients that are disconnected. A subscriber that falls more than 32 MB behind is disconnected.

**Client addresses**: Limits count connections by client address. A connection may name another client address (`CF-Connecting-IP`) only if it comes from an address in `TRUSTED_PROXIES` (default: this machine and Docker's bridge networks, `127.0.0.0/8,::1/128,172.16.0.0/12`). Set it to the address your proxy or Cloudflare Tunnel connects from. Anything else is counted by its own address, private networks included. When `TRUST_X_FORWARDED_FOR=true`, the broker reads the rightmost `X-Forwarded-For` entry that is not a trusted proxy instead of `CF-Connecting-IP`.

**Publish limits**: Each public key may have at most `MAX_CONNECTIONS_PER_KEY` (default 3; opening another closes the oldest connection for that key) concurrent connections, publish payloads up to `PUBLISH_MAX_BYTES` (default 16384) bytes at QoS 0 or 1, and send 50 messages/s (burst 1000). In addition, every publisher behind one client address (IPv6: per /64) also shares `PUBLISH_RATE_PER_IP` (default 50/s, burst `PUBLISH_BURST_PER_IP` 5000), and one address may log in with at most `NEW_KEYS_PER_IP_PER_HOUR` (default 20) public keys the broker has not seen before. One address may have `MAX_CONNECTIONS_PER_IP` (default 100) connections open. Set `DISCONNECT_EXPIRED_SESSIONS=true` to disconnect publisher sessions whose login token `exp` has passed during the minute maintenance loop (default `false`). See `.env.example`.

**Blocklist**: Public keys and client addresses listed in `BLOCKLIST_PATH` (default `/data/blocklist.txt`, one key, address or CIDR range per line, `#` for comments) are refused, and connected clients the list covers are disconnected. The file is checked for changes every minute, and a missing file blocks nothing. Refusals are counted as `blocked=` in the `[STATS]` line and recorded in `BLOCKLIST_HITS_PATH` (default `/data/blocklist-hits.jsonl`, one JSON object per line: time, kind, address, public key, the claims of the token sent, Cloudflare country and User-Agent; the same key and address at most once per 10 minutes, with a count of the repeats in between). The first time a key is seen from an address is also logged.

**Logging**: The broker logs logins, disconnects, refusals and a `[STATS]` line every minute. Set `LOG_LEVEL=debug` to also log every message.

## Installation

```bash
npm install
```

## Usage

### Development
```bash
npm run dev
```

### Production
```bash
npm run build
npm start
```

### Docker Compose

For easy deployment with Docker:

1. **Setup environment**:
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

2. **Start the broker**:
   ```bash
   docker-compose up
   ```

3. **Run in background**:
   ```bash
   docker-compose up -d
   ```

4. **Stop the broker**:
   ```bash
   docker-compose down
   ```

The Docker setup includes:
- **Port 8883**: WebSocket MQTT port exposed
- **Persistent data**: Abuse detection database stored in `./data/`
- **Configuration**: Reads from your `.env` file
- **Auto-restart**: Container automatically restarts on failure

## Connecting Clients

### JavaScript/Node.js Example

```javascript
const mqtt = require('mqtt');
const { createAuthToken } = require('@michaelhart/meshcore-decoder');

const privateKey = 'YOUR_64_BYTE_PRIVATE_KEY_HEX'; // MeshCore format
const publicKey = '7E7662676F7F0850A8A355BAAFBFC1EB7B4174C340442D7D7161C9474A2C9400';
const clientId = 'meshcore_test_client';

async function connect() {
  // Generate auth token
  const password = await createAuthToken(
    {
      publicKey: publicKey,
      aud: 'mqtt.yourdomain.com', // Must match AUTH_EXPECTED_AUDIENCE in .env
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 86400 // 24 hours
    },
    privateKey,
    publicKey
  );

  const client = mqtt.connect('ws://localhost:8883', {
    clientId: clientId,
    username: `v1_${publicKey}`,
    password: password
  });

  client.on('connect', () => {
    console.log('Connected!');
    client.subscribe('meshcore/#');
  });

  client.on('message', (topic, message) => {
    console.log(`${topic}: ${message.toString()}`);
  });
}

connect();
```

## Topics

Publishers can only publish to topics with the following format:

- `meshcore/{IATA_CODE}/{PUBLIC_KEY}/{subtopic}`

Examples:
- `meshcore/SEA/7E7662676F7F0850A8A355BAAFBFC1EB7B4174C340442D7D7161C9474A2C9400/packets`
- `meshcore/SEA/7E7662676F7F0850A8A355BAAFBFC1EB7B4174C340442D7D7161C9474A2C9400/status`

Where:
- `{IATA_CODE}` must be a valid 3-letter IATA airport code (e.g., SEA, PDX, BOS) or `test` for testing
- `{PUBLIC_KEY}` must be the full 64-character hex public key (matching your authenticated public key)
- `{subtopic}` must be `packets`, `status`, `raw`, or `serial/responses`

**Important**: The broker itself publishes `meshcore/{IATA_CODE}/{PUBLIC_KEY}/internal`, when a publisher starts sending and then at most once a minute. It is ADMIN-only and contains PII (Personally Identifiable Information) from JWT payloads. Only subscribers with role 1 (admin) can access these topics.

Messages from publishers are never retained.

All published messages must be valid JSON and contain an `origin_id` field matching your authenticated public key. In the future, this requirement and the origin_id field may be removed, as they are a part of the MQTT session. For now, this is largely for backwards compatibility.

Subscribers (read-only users) can subscribe to any topic including wildcards like `meshcore/#`. Their role and regions (or `allow` and `deny`) decide which messages they receive. A subscription that could not deliver anything is refused in the SUBACK (`0x80`), without closing the connection.


## Deployment

This project can be deployed in several ways:

### Docker Compose (Recommended for development/testing)
See the [Docker Compose](#docker-compose) section above for quick local deployment.

### Nixpacks (for Dokploy and similar platforms)
The build process will:
1. Install dependencies
2. Compile TypeScript to JavaScript
3. Run the compiled server

For setting up with TLS using Cloudflare Tunnels, see [docs/cloudflare-tunnels.md](docs/cloudflare-tunnels.md). This is the recommended way to deploy the MQTT broker in production.


## License

MIT License

Copyright (c) 2025 Michael Hart michaelhart@michaelhart.me (https://github.com/michaelhart)

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
