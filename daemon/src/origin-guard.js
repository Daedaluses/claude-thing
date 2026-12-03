// Who may talk to the daemon. It binds 127.0.0.1, but that alone keeps out
// only other machines: every web page open in the user's browser can still
// reach it. Browsers do not apply the same-origin policy to WebSockets, and a
// cross-site POST goes out (opaquely) without any CORS preflight — so without
// this, any site could open /ws, watch permission requests arrive, and answer
// them "allow", or post forged hook events onto the device.
//
// Two checks, both cheap and neither needing a shared secret:
//
//   Host   — must name a loopback address. A DNS-rebinding page reaches
//            127.0.0.1 under its own hostname, so its Host header gives it away.
//   Origin — browsers attach it to every WebSocket handshake and cross-origin
//            POST, and a page cannot forge it. When present it must be a
//            loopback page (the control page itself, the Vite dev server, the
//            emulator shell). Native clients — Claude Code's http hooks, the
//            Swift connector, the emulator's Node bridge, curl — send none, and
//            pass.

const LOOPBACK_HOSTNAMES = new Set(['127.0.0.1', 'localhost', '[::1]']);

function loopbackHostname(hostname) {
  return LOOPBACK_HOSTNAMES.has(String(hostname).toLowerCase());
}

// Host header → allowed? A request with no Host at all is refused: every
// HTTP/1.1 client sends one, and the check is meaningless without it.
export function isAllowedHost(host) {
  if (!host) return false;
  try {
    return loopbackHostname(new URL(`http://${host}`).hostname);
  } catch {
    return false;
  }
}

// Origin header → allowed? Absent means a non-browser client. "null" (sandboxed
// iframes, file:// pages, some redirects) is a browser hiding where it came
// from, which is exactly what must not be trusted.
export function isAllowedOrigin(origin) {
  if (origin === undefined) return true;
  try {
    const u = new URL(origin);
    return (u.protocol === 'http:' || u.protocol === 'https:') && loopbackHostname(u.hostname);
  } catch {
    return false;
  }
}

// One verdict for a request (plain HTTP or WebSocket upgrade): null when it may
// proceed, otherwise the reason it was refused, for the log.
export function rejectReason(headers) {
  if (!isAllowedHost(headers.host)) return `host ${JSON.stringify(headers.host || '')}`;
  if (!isAllowedOrigin(headers.origin)) return `origin ${JSON.stringify(headers.origin)}`;
  return null;
}
