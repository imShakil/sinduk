# Ephemeral Secret Sharing (`sinduk send`)

Share one-time, expiring secrets with anyone through your self-hosted Relay v2 without letting the relay read them.

## How Zero-Knowledge Send Works

1. Your client generates a random 256-bit AES-GCM key locally and encrypts the secret (`AAD: sinduk-send-v1`).
2. Only `{ciphertext, nonce, ttl_seconds, max_views}` is uploaded to `POST /api/v2/sends`.
3. The decryption key lives strictly in the URL `#fragment` (`https://relay.example.com/send/<id>#<key>`), which browsers never send over HTTP to servers.
4. When a recipient opens the link (or runs `sinduk send receive`), decryption happens in-browser via WebCrypto (`send_view.js`) or locally in Python, and the relay enforces burn-after-read `max_views` and TTL expiration.

## CLI Usage

```sh
# Share an existing secret from Personal Store or a vault
sinduk send create --secret stripe-key --ttl 1h --max-views 1 --clip

# Share ad-hoc text from stdin or interactive prompt
sinduk send create --name "staging-db-pw" --ttl 24h --max-views 2

# Receive via CLI
sinduk send receive "https://relay.example.com/send/snd_abc123#base64key"

# Revoke early
sinduk send delete snd_abc123
```

## Web UI Usage

Open any secret in `sinduk web` and click **Share** in the detail modal to pick expiration & max views and copy the `#fragment` link once.
