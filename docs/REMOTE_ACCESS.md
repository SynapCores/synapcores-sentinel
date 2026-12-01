# Remote dashboard access

The current SynapCores Sentinel dashboard has **no built-in login, user accounts,
sessions, TLS listener or browser access roles**. It is read-only, but reports
contain operational information such as source IPs, local listeners and security
posture. Authentication must happen before remote traffic reaches it.

The daemon requires a loopback `metrics_bind`, normally `127.0.0.1:9789`.
`0.0.0.0` and a public/VPN interface address are rejected by configuration
validation. The live report is `/report`; JSON is `/api/report`, counters are
`/metrics`, and readiness is `/healthz`. The current local demonstration is not
an Internet deployment.

## Recommended for an operator: an SSH tunnel

Keep the daemon on the remote host's loopback interface. From the operator's
computer, use an existing approved SSH account with key authentication:

```sh
ssh -N -T -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:9789:127.0.0.1:9789 \
  approved-user@server.example
```

Replace the example account and host with the actual approved destination.
Verify the server's SSH host key through your normal trusted process. Keep the
tunnel open, then visit **http://127.0.0.1:9789/report** on the operator's computer.
The SSH connection provides remote authentication and encryption; HTTP stays
within each machine's loopback connection. Ctrl-C closes the tunnel. This uses
[OpenSSH local port forwarding](https://man.openbsd.org/ssh#L) and
[forwarding failure detection](https://man.openbsd.org/ssh_config#ExitOnForwardFailure).

The SSH server/account must permit this local forwarding destination. An
administrator can restrict a dedicated account with `AllowTcpForwarding local`
and `PermitOpen 127.0.0.1:9789`, subject to its existing effective SSH policy.
Those forwarding restrictions alone do not remove any shell access the account
already has. This guide makes no SSH configuration changes. See
[OpenSSH server forwarding controls](https://man.openbsd.org/sshd_config#AllowTcpForwarding)
and [PermitOpen](https://man.openbsd.org/sshd_config#PermitOpen).

**The browser port must match the daemon's port.** Its Host check compares the
complete authority, including port. Forwarding local port `19789` to remote
`9789` makes the usual browser request fail with 403. If local `9789` is already
occupied, retain that existing process and choose a different matching port on
both ends after configuring the remote daemon accordingly. First-run setup may
also select another free port; use the actual printed port in all three places.

A VPN can protect the SSH connection or access to an authenticated gateway.
Joining a VPN alone does not make the remote machine's `127.0.0.1` reachable;
the dashboard still needs a tunnel or a gateway on that host.

## For a shared browser URL: an authenticated HTTPS gateway

Use a reviewed deployment with this path:

```text
Browser → HTTPS gateway → identity provider / SSO + MFA
                       → loopback-only Sentinel dashboard
```

The gateway must enforce an approved-user/group policy, session expiry and
logout. MFA is configured and enforced at the identity provider. Keep the daemon
unprivileged and its backend inaccessible from public, LAN and VPN interfaces;
only the gateway should expose the chosen HTTPS hostname. Protect all report,
API and metrics routes, rather than securing only the HTML landing page.

One implementation option is NGINX with OAuth2 Proxy. Follow the maintained
[OAuth2 Proxy NGINX integration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/integrations/nginx/)
and [NGINX auth_request documentation](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html)
for identity/session enforcement. These are building blocks, not a tested
Sentinel-specific deployment configuration.

This daemon's browser guard adds requirements beyond a generic proxy example:

- Authenticate and authorize before forwarding a dashboard request. The backend
  does not authenticate identity headers, bearer tokens or cookies itself.
- Allow only the configured public hostname. Check any supplied browser Origin
  against the exact approved public origin before adapting the upstream request.
- Use HTTP/1.1 upstream; the guard accepts only GET requests with that version.
- Send exactly one canonical internal Host, such as `127.0.0.1:9789`. A supplied
  Origin must become the corresponding `http://127.0.0.1:9789` only after the
  external origin has passed the gateway's policy. Forwarding the public Host or
  HTTPS Origin unchanged receives 403 from the current daemon.
- Do not bypass these controls by blindly stripping client Origin headers,
  trusting arbitrary forwarded headers, disabling authentication, enabling broad
  CORS, or publishing the backend port. Remove unnecessary identity credentials
  before the backend hop; the daemon has no use for SSO access tokens.

NGINX can set upstream HTTP version and headers explicitly; see its
[proxy module documentation](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header).
The correct configuration depends on the chosen hostname, gateway, identity
provider and network layout, so this guide intentionally contains no drop-in
public-proxy configuration that might omit one of those checks.

## Acceptance before enabling remote access

Verify the chosen deployment with actual requests: approved authenticated users
can read the dashboard and JSON; unauthenticated, unauthorized and expired
sessions cannot read any reporting route; unapproved Host/Origin values are
rejected; and the backend port remains unreachable directly. Use GET for these
checks—the current dashboard does not support HEAD. Authentication-gateway
failure must deny access rather than expose the backend. Confirm that reports,
audit evidence and other state files are not published by a static file server.

The SSH command and gateway plan above are instructions for deployment. No
Internet listener, DNS record, tunnel, identity-provider registration or external
access permission was created while writing this guide.
