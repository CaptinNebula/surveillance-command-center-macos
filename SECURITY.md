# Security policy

## Reporting a problem

Please report security problems privately: open the **Security** tab of this repository and choose
**Report a vulnerability**. Do not open a public issue, and do not include real passwords, webhook
URLs or scan results.

Only the latest version on the `main` branch receives fixes.

## How the dashboard is protected

- Every page and endpoint needs a login. Five wrong attempts from one address in five minutes lock that address out.
- It listens on `127.0.0.1` (this computer only) unless you change `DASHBOARD_HOST`.
- The stock password cannot be used once the dashboard is reachable from other devices. The app refuses to start.
- API calls need a header that other websites cannot send, so a page you visit cannot control the dashboard.
- The login travels over plain HTTP. On a network you do not fully trust, put an HTTPS reverse proxy or a VPN in front.
- It is built for personal use on a private network. Do not expose it directly to the internet.
