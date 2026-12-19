# docker-mcp-server

A read-only MCP server that lets Claude (or any MCP client) look at Docker containers on your servers:
list containers, status, curated `docker inspect`, and logs. Nothing in it can start, stop, exec into,
or change a container or a server.

```
Claude Code ──Bearer token──▶ /mcp ─┐
                                    ├─ docker-mcp ──SSH (password, pinned host key)──▶ server: docker ps/inspect/logs
You (browser) ──admin login──▶ /admin ┘
```

## Tools

| Tool | What it returns |
|---|---|
| `list_servers` | Server names Claude may use, and whether each is verified |
| `list_containers(server, all?)` | id, name, image, state, status, created, ports |
| `container_status(server, container)` | running/exited, exit code, OOM-killed, times, restart count, health |
| `inspect_container(server, container)` | image, cmd, env **names only (values always `***`)**, labels, ports, mounts, networks, limits |
| `container_logs(server, container, tail?, sinceMinutes?, grep?, timestamps?)` | stdout+stderr, max 2000 lines / 200k chars |

## Security model

- **Two doors.** `/mcp` accepts only the MCP bearer token. `/admin` accepts only the admin login (form login,
  session, CSRF). The token does not open the admin UI, so an MCP client can never see, add or change servers.
- **Fixed commands only.** The service can run exactly `docker version`, `docker ps`, `docker inspect`
  and `docker logs`. Container and server names are checked against strict patterns, and every argument is
  single-quoted again before it reaches the remote shell.
- **Passwords** are encrypted with AES-256-GCM (`MCP_ENCRYPTION_KEY`) in `servers.json` (mode 600), are
  never shown in the UI after saving, and are never returned by any tool.
- **Host keys are pinned.** A new server cannot be used until an admin presses **Test**, which records its
  SSH host key fingerprint. If the key ever changes, connections are refused (MITM protection) until an admin
  resets it.
- **Audit log.** Every tool call and admin action is logged under the `audit` logger.
- `CONTAINER_NAME_PATTERN` (regex) hides containers whose names don't match, on every server.

The SSH user needs access to Docker: membership in the `docker` group, or `sudo` for docker
(tick "Run docker with sudo -n"). Either is root-equivalent **on that server for whoever holds the password**,
which is why the password stays inside this service. For least privilege, create a dedicated user with sudo
limited to the read-only commands:

```
# /etc/sudoers.d/docker-mcp
docker-mcp ALL=(root) NOPASSWD: /usr/bin/docker ps *, /usr/bin/docker inspect *, /usr/bin/docker logs *, /usr/bin/docker version *
```

## Run

```bash
cat > .env <<EOF
MCP_AUTH_TOKEN=$(openssl rand -hex 32)
MCP_ENCRYPTION_KEY=$(openssl rand -base64 32)
ADMIN_USERNAME=admin
ADMIN_PASSWORD=<at least 12 characters>
# optional: CONTAINER_NAME_PATTERN=(billing|configurator)-.*
# optional: route all SSH through a SOCKS5 proxy (e.g. `ssh -D 1080 bastion`); the proxy resolves hostnames
# SSH_SOCKS_PROXY=127.0.0.1:1080
EOF
chmod 600 .env
docker compose up -d --build
```

Keep `MCP_ENCRYPTION_KEY` safe: without it the stored passwords cannot be decrypted (re-enter them).

Without Docker: `mvn package && MCP_AUTH_TOKEN=... MCP_ENCRYPTION_KEY=... ADMIN_PASSWORD=... java -jar target/docker-mcp-server-1.0.0.jar`

## Use

1. Tunnel to it from your Mac: `ssh -N -L 8085:127.0.0.1:8085 <mcp-host>`
2. Open http://localhost:8085/admin, log in, add servers, press **Test** on each. Compare the pinned
   fingerprint with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server.
3. Connect Claude Code:
   ```bash
   claude mcp add --transport http docker-mcp http://localhost:8085/mcp \
     --header "Authorization: Bearer <MCP_AUTH_TOKEN>"
   ```
4. Optional: on the **Tokens** page, create one token per person or client (shown once, stored only as a
   SHA-256 hash in `data/tokens.json`) and revoke it there when it is no longer needed. The `.env` token
   always works and is changed only in `.env`.
5. The **History** page lists every tool call with its token, server, container, arguments, result and
   duration, filterable by token, tool, server and errors. The newest 2000 calls are kept in
   `data/history.jsonl`; each call is also in the `audit` log.

## Develop

`mvn test` runs unit tests and an end-to-end test that starts the app, logs in to the admin UI, adds a server
backed by an embedded SSH server with a fake `docker`, pins its host key and calls every MCP tool.
