# LAN setup for DSH Mobile

This guide targets harness `0.2.1-rc.2`. The patch instructions below remain
available for `0.2.0-rc.1`, `0.1.7-rc.x`, and `0.1.6-alpha.x`.

The harness authenticates every API call and WebSocket stream. On startup it prints a
root URL containing a launch token. In DSH Mobile, connect to the host, choose **Sign in**,
and paste that startup link or its token. The app exchanges it for the host's browser
session cookie through the existing transport. A token is accepted only by the root
exchange; it is not an API bearer token. Keep the startup link private.

Authentication does not encrypt plain HTTP. Use a trusted LAN, a TLS reverse proxy,
or the separately maintained [dsh-relay](https://github.com/sorsama/deepseek-harness-relay).
A TLS proxy encrypts traffic; the harness still authenticates it. The relay has its own
pairing and credential policy. Current-master relay validation is recorded separately
in [the validation report](../docs/VALIDATION-0.11.0.md).

For USB or an emulator, keep the default loopback listener and run
`adb reverse tcp:3080 tcp:3080`, then connect to `127.0.0.1:3080` and sign in.
No LAN patch is needed.

The web listener defaults to `127.0.0.1`. Since 0.2.1-alpha.2 it accepts a specific IPv4
or IPv6 bind address, so a LAN connection no longer needs a patch:

```sh
dsh web --host 192.168.1.20
```

Use the computer's actual LAN address. Wildcard binds such as `0.0.0.0` remain
unsupported by the CLI. The listener's own bind address passes the Host fence;
add `--trusted-host myhost.local` when using a hostname instead.

Host/Origin checks are separate
from authentication: an untrusted authority gets 403, while a trusted authority without
a valid browser session gets 401.

## Older hosts: LAN patch

1. Locate your harness home: `$DSH_HOME` or `~/.dsh` (on Windows typically
   `C:\Users\<you>\.dsh`). The web profile lives at
   `<harness-home>/profiles/web/cordis.patch.yml`.

2. If the file does not exist, create it. Append (or merge) the row from
   [`cordis.patch.lan.yml`](./cordis.patch.lan.yml) — it restates the
   `webserver` row to bind all interfaces:

   ```yaml
   - id: webserver
     name: '@deepseek-ai/dsh-host-webserver'
     inject: [webStartup]
     config:
       host: '0.0.0.0'
       port: 3080
   ```

3. Restart the harness web profile:

   ```sh
   dsh web
   ```

   The URL line now prints a LAN address:

   ```
   dsh web: http://127.0.0.1:3080 (LAN: http://192.168.1.20:3080)
   ```

   When bound to all interfaces, the harness automatically trusts its own
   LAN IP literals (the `/api` trust fence derives them from the bind host),
   so no `--trusted-host` entry is needed for a plain IP connection. If you
   reach the harness through a hostname instead, add it explicitly:

   ```sh
   dsh web --trusted-host myhost.local
   ```

4. In DSH Mobile, make sure **Local network** is selected on the connect
   screen, then tap **Scan network** or enter `192.168.1.20` / `3080` manually.
   Relay mode will not find a harness patched this way — it looks for relays.

## Native HTTPS (alpha.2)

```sh
dsh web --host 192.168.1.20 --tls-cert /path/server.crt --tls-key /path/server.key
```

The certificate must match the address used by the phone and chain to a trusted
certificate authority. Enter the full `https://` URL and port in the app, then
sign in with the startup link. HTTP and native HTTPS sessions have distinct
cookie audiences; sign in again when changing protocols.

## HTTPS via your own reverse proxy

The app can also connect through a TLS reverse proxy, such as Caddy, nginx,
or Traefik, for setups like
`https://agent.home` on a homelab. What has to be true:

1. **The proxy terminates TLS and forwards to the harness** (loopback or the
   LAN bind above). With Caddy that is the whole Caddyfile:

   ```
   agent.home {
       reverse_proxy 127.0.0.1:3080
   }
   ```

2. **The harness trusts the proxy's hostname.** The app (like a browser)
   sends `Host: agent.home`, and Caddy forwards it unchanged, so:

   ```sh
   dsh web --trusted-host agent.home
   ```

3. **The phone trusts the certificate.** A LAN proxy is usually signed by a
   local CA (Caddy's internal CA, mkcert); install that CA certificate on the
   phone (Android: Settings → Security → Install a certificate → CA
   certificate). A certificate the phone does not trust fails the connect
   with the HTTPS message below.

4. In the app, enter `https://agent.home` in the host field — or just the
   hostname with port 443, which the app reads as HTTPS. A port typed inside
   the host field (`https://agent.home:8443`) wins over the port field, so
   pasting the proxy's URL as-is works.

## Behind Cloudflare Tunnel and Cloudflare Access

For a harness on a public server, published with a Cloudflare Tunnel and
protected by a Cloudflare Access application. Access stops every request until
it sees a credential it accepts, so the app has to carry one. What has to be true:

1. **The tunnel forwards the public hostname to the harness.** Point the
   tunnel's public hostname (say `dsh.example.com`) at `http://localhost:3080`.
   The harness can stay bound to loopback: the tunnel connects from the same
   machine. WebSockets must be on for the zone (they are by default).

2. **The harness trusts the public hostname.** The tunnel forwards the `Host`
   the app sent, unless it rewrites it with `httpHostHeader`, so:

   ```sh
   dsh web --trusted-host dsh.example.com
   ```

3. **The app has a credential for the hostname.** On the Connect screen, pick
   the *Cloudflare* tab (beside *This phone*, *Local network* and *Relay*) and
   enter `dsh.example.com`. The card below the field gives it one of:

   - **A sign-in in your browser.** *Sign in with browser* opens the Access
     login page in the phone's own browser, the same flow
     `cloudflared access login` runs on a computer, so Google and every other
     identity provider work. Once you are through, Cloudflare hands the
     application token to the app (sealed to a key made for that one sign-in)
     and the card says until when it is valid. Cloudflare hands over the team
     session as well, and the app uses it to renew the application token by
     itself, as `cloudflared` does, until the team's global session duration
     runs out; sign in again after that.
     Leave the application's *binding cookie* setting off for this method,
     since the app sends the token without the browser cookie it would be
     bound to.
   - **A service token** (no expiry, good for unattended use). Create one in
     Zero Trust under Access → Service credentials, then add a policy to the
     application with the **Service Auth** action that includes that token.
     Tap *Service token* and enter its Client ID and Client Secret.

   Settings → Connection → Cloudflare Access lists every saved hostname and
   does the same, and also takes a `*.example.com` entry, which covers every
   subdomain with a service token only, or a token pasted from
   `cloudflared access token -app=https://dsh.example.com`.

4. **Connect.** Still on the *Cloudflare* tab, tap *Connect*. The app always
   uses HTTPS there, on port 443 unless you type another. Access sits in front
   of the harness, not in place of its own sign-in, so the app then asks once
   for the launch token, as it does on a local network: paste the link
   `dsh web` prints, or just its `token=` value. (Typing that link into the
   host field instead would point the app at the server's loopback address,
   which the phone cannot reach.)

The credentials are encrypted with an Android Keystore key, as relay pairings
are, and the app sends them only to the hostname they were saved for, even when
a redirect points somewhere else. The in-app Browser tab only gets through
Access with the sign-in method: it is a web view and does not send the service
token headers.

## Troubleshooting

The app names the failure it hit; find that heading below. Everything here is run on the
**computer** — the phone is the device that reports the problem, not the one that fixes it.

### "Nothing answered" / the connect stalls and times out

The packets are being dropped, not refused. Almost always the computer's firewall: Windows puts an
unrecognised network into the **Public** profile, which blocks inbound TCP. In an elevated
PowerShell:

```powershell
New-NetFirewallRule -DisplayName "DeepSeek Harness (dsh web)" -Direction Inbound `
    -Action Allow -Protocol TCP -LocalPort 3080 -Profile Private,Domain
```

Then set the Wi-Fi/Ethernet connection to **Private** (Settings → Network & internet → *your
network* → Network profile type). If it still times out, the router is the suspect: many have
*AP isolation* / *client isolation* that stops wireless clients reaching wired ones, and guest
SSIDs almost always do. Check that the phone's IP and the computer's IP share their first three
octets.

### "Refused the connection"

The computer is reachable and nothing is listening on that port — the harness is still bound to
loopback. Confirm:

```powershell
netstat -ano | findstr 3080
```

`127.0.0.1:3080` means the LAN patch is not in effect; `0.0.0.0:3080` means it is. Re-check
`<harness-home>/profiles/web/cordis.patch.yml` against the steps above and restart `dsh web`.
If you changed the port, make sure the app's Port field matches.

### "The harness rejected this address" (HTTP 403)

The trust fence only auto-trusts the IP literals it derives from the bind host. Connect using the
IP address rather than a hostname, or start the harness with `dsh web --trusted-host myhost.local`.

### "Cloudflare Access did not let the request through"

Cloudflare Access answered instead of the harness, redirecting to its sign-in page. Either no
credential is saved for this exact hostname (Settings → Connection → Cloudflare Access), the
service token is not included in a policy with the **Service Auth** action, or the sign-in has
expired. Each saved hostname shows when its sign-in runs out.

### "Not on this phone's network"

The address you typed is outside the phone's own /24, so nothing on the phone can route to it — and
**Scan network** cannot find it either, since the sweep only walks the phone's own subnet. Different
bands of one SSID (2.4 GHz vs 5 GHz) are normally the same subnet and are fine; a *guest* SSID
usually is not. Compare `ipconfig` on the computer with the address the app reports.

### "The secure (HTTPS) connection failed"

The socket opened but the TLS handshake did not survive it. Two causes, in order of likelihood:

- **The phone does not trust the certificate.** Install the CA that signed the proxy's
  certificate on the phone (step 3 above). Caddy's internal root lives at
  `~/.local/share/caddy/pki/authorities/local/root.crt` on the proxy host.
- **The address does not actually serve HTTPS.** `https://` typed at a plain-HTTP harness port
  gets an answer TLS cannot read. Connect without `https://` — the harness's own port speaks
  plain HTTP, always.

### "Its event stream would not open"

The `/api` calls succeed but the WebSocket upgrade does not. A VPN, private DNS, or an HTTP proxy on
the phone is the usual cause — turn it off and retry.

### Finding the computer's LAN IP

```sh
ipconfig                      # Windows
ip addr                       # Linux
ipconfig getifaddr en0        # macOS (Wi-Fi)
```

## Notes

- **Security**: every API request requires a valid browser session. LAN HTTP still
  transmits that session and all content without encryption. Only expose the listener
  on a trusted network, and see [../docs/SECURITY.md](../docs/SECURITY.md).
- **Privileged features**: since harness 0.1.2 there is no loopback-only tier
  — a device that has exchanged the startup link reaches settings, credentials,
  host directory pickers and agent-preset authoring like the web GUI does. Only
  a relay's own `privilegedMethods` policy narrows that (see
  [../docs/SECURITY.md](../docs/SECURITY.md)).
- **File attachments**: a file attached in the app is copied verbatim onto this
  computer, into the harness's attachment store, over the same unencrypted link.
- **Revert**: delete the patch row and restart to return to loopback-only.
- **Same device**: a harness running on the phone itself (in Termux) or
  forwarded to it with `adb reverse tcp:3080 tcp:3080` needs none of this
  page. Pick **This phone** in the app; with Termux it can also start and stop
  the harness and sign in on its own. See [`TERMUX.md`](./TERMUX.md).
