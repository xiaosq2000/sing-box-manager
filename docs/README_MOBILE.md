# Official sing-box Mobile Apps

Checked on 2026-11-29.

Use the latest official stable iOS or Android `sing-box` app. Each account
receives one unified remote profile containing all enabled protocols; protocol
and route selection happen inside the app.

## Import a remote profile

1. Install the official [iOS](https://sing-box.sagernet.org/clients/apple/) or
   [Android](https://sing-box.sagernet.org/clients/android/) app.
2. Open the subscription portal link provided by the operator.
3. Use one of three import methods on the page:
   - Tap **在 sing-box 中打开** on the phone and confirm the remote-profile import.
   - Scan the QR code with the iOS camera or Android `sing-box` scanner.
   - Copy the remote-profile URL into the app manually.
4. Refresh the profile and enable automatic updates in the app settings.
5. Start the profile, pick a protocol under the `proxy` selector, and pick a
   routing strategy (default: `china-direct`).

**下载 JSON** saves a static copy that does not auto-update; prefer the remote
profile.

## Strategies and protocols

| Strategy       | Behavior                                                                                |
| -------------- | --------------------------------------------------------------------------------------- |
| `direct`       | Direct all allowed traffic, including AI. Uses platform local DNS.                      |
| `ai-only`      | Proxy community-listed AI destinations. Direct the rest.                                |
| `gfw-proxy`    | Proxy GFWList and AI destinations. Direct the rest.                                     |
| `china-direct` | Direct recognized China destinations. Proxy the rest. AI and GFW matches take priority. |
| `global`       | Proxy allowed traffic except LAN and configured direct exceptions.                      |

Mobile and desktop mixed profiles share routing rules, rule sets, AdGuard
filtering, and DNS policy. Seven remote rule sets update daily through the
selected proxy protocol, so first-start rule downloads require a working proxy.
DNS returns real answers rather than FakeIP addresses.

The `proxy` selector lists only enabled account protocols (`trojan`,
`hysteria2`, `naive`, and `snell` when configured). Switching protocols takes
effect immediately without restarting the core. See
[OPERATIONS.md](OPERATIONS.md#snell-v6) for Snell v6 enablement.

## Credentials and revocation

- Subscription URLs, import URIs, and QR codes are credentials. Do not share
  screenshots or upload QR images to online scanners.
- QR images are generated locally on the server with `segno`.
- Disabling an account, disabling portal access, or rotating the subscription
  counter rejects affected URLs immediately. Rotating a link does not revoke
  protocol credentials inside an already-downloaded profile.

## Import URI contract

The official libbox import URI stores the profile name in the fragment:

```text
sing-box://import-remote-profile?url=<percent-encoded-remote-url>#<percent-encoded-name>
```

Unified remote profile URL:

```text
https://vpn.example.com/sub/<token>?format=mobile
```

- Profile name: `<username> - sing-box`.
- `/sub/<token>/` serves the browser portal page; `/sub/<token>` or
  `/sub/<token>?format=mobile` serves the JSON profile with `ETag` and
  `Subscription-Userinfo` headers.
- Legacy `protocol=` query parameters return HTTP `400`.
