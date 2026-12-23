# Sinduk Relay v2 Deployment Guide

The Sinduk Relay v2 server (`sinduk server start`) runs behind **Waitress** (WSGI) with SQLite WAL mode by default. Always terminate TLS in front of the relay on public or shared networks.

## 1. Docker

Build and run the relay container with persistent storage:

```bash
docker build -t sinduk-relay .
docker run -d \
  --name sinduk-relay \
  -p 127.0.0.1:8742:8742 \
  -v sinduk_server_data:/root/.config/sinduk/server \
  sinduk-relay
```

Bootstrap the first organization owner inside the container:

```bash
docker exec -it sinduk-relay sinduk org bootstrap --name "Alice Owner"
```

Verify health:

```bash
curl -fsS http://127.0.0.1:8742/api/v2/health
```

## 2. Caddy (Automatic HTTPS / TLS)

Bind Waitress to `127.0.0.1:8742` and let Caddy terminate TLS:

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:8742 {
        header_up X-Real-IP {remote_host}
    }
}
```

## 3. Tailscale (Private Mesh / Zero-Port-Forwarding)

Run the relay bound to `127.0.0.1:8742` and expose it privately over your tailnet with `tailscale serve`:

```bash
sinduk server start --host 127.0.0.1 --port 8742 --daemon
tailscale serve --bg 8742
```

Teammates then configure:

```bash
export SINDUK_SYNC_SERVER="https://<machine>.<tailnet>.ts.net"
```

## 4. Storage Interfaces (`MetaStore` & `BlobStore`)

Server metadata (`principals`, `vault_acl`, `invites`, `join_requests`, `server_audit`) and encrypted bundle blobs (`vault_blobs_v2`) are separated behind `MetaStore` and `BlobStore` in `sinduk/server_storage.py`, defaulting to `SQLiteMetaStore` and `SQLiteBlobStore`.
