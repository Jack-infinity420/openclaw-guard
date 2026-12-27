# Deployment templates

These files are **templates**, not ready-to-run production configuration. Replace
the example paths, user name, and IP address before installing them.

| File | Purpose | Placeholders to review |
| --- | --- | --- |
| `guard-live.service` | Read-only Session collector (`openclaw_guard.monitor`) | `User=guard`, `/opt/openclaw-guard`, `/srv/openclaw`, `/etc/openclaw-guard/monitor.env`, `/run/openclaw-guard` |
| `guard-review.service` | Loopback-only audit UI and isolated demo (`openclaw_guard.web`) | `User=guard`, `/opt/openclaw-guard`, `/etc/openclaw-guard/review.env`, `/var/lib/openclaw-guard`, `/srv/openclaw` |
| `guard-certificate.service` / `.timer` | Renew the IP certificate used by the review endpoint | `User=caddy`, `/opt/guard-cert`, `/var/lib/caddy/guard-tls` |
| `renew_ip.py` | ACME IP-certificate renewal helper | Set `GUARD_REVIEW_IP`; point `DIR` / `ACCOUNT_ROOT` at your Caddy data directories; install `deploy/requirements-cert.txt` into `/opt/guard-cert/venv` |
| `review.Caddyfile` | HTTPS reverse proxy in front of the review UI | Set `GUARD_REVIEW_HOST` to the public IP address or hostname |

For the certificate helper, create its virtualenv and install the ACME dependencies:

```bash
python -m venv /opt/guard-cert/venv
/opt/guard-cert/venv/bin/pip install -r deploy/requirements-cert.txt
```

`monitor.env` must define `GUARD_GATEWAY_PORT` and `GUARD_GATEWAY_VERSION`.
`review.env` must define the review credentials (`GUARD_REVIEW=1`,
`GUARD_REVIEW_SHA256`, and optionally `GUARD_REVIEW_EXTRA_USERS_JSON`) as documented
in the top-level `README.md`. The collector never reads session content into the
review page; the review service has no access to the private environment files or
the live OpenClaw Session directory.
