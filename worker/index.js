// Agent Mail Rails — Deterministic Multi-Provider Programmable Email & OTP Extraction Worker
// Live-verified zero-CAPTCHA providers: temp-mail.io, guerrillamail, maildrop.cc, restmail.net

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Api-Key",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
  });
}

const MAX_BODY_BYTES = 32768; // 32 KiB max payload
const MAX_EXTRACT_RESULTS = 10;

export function isSafePublicHttpsUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return false;
    if (u.username || u.password) return false;
    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    if (!host || !host.includes(".")) return false; // reject localhost & single-label LAN/Docker hosts
    if (host.startsWith("[") || host.includes(":")) return false; // reject IPv6 literals
    if (/\.(local|internal|lan|home|arpa|localhost)$/.test(host)) return false;
    // Reject IPv4 literals in private/loopback/link-local/metadata/CGNAT/reserved ranges
    const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4) {
      const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
      if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
      if (a === 169 && b === 254) return false; // metadata / link-local
      if (a === 172 && b >= 16 && b <= 31) return false;
      if (a === 192 && b === 168) return false;
      if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    }
    return true;
  } catch {
    return false;
  }
}

export function cryptoRandomPrefix() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return "agent_" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function extractOtpAndLinks(text = "", subject = "") {
  const safeText = String(text).slice(0, MAX_BODY_BYTES);
  const safeSubject = String(subject).slice(0, 1024);
  const combined = `${safeSubject}\n${safeText}`;
  const otps = new Set();

  // High-confidence contextual OTP patterns (code/otp/pin/verify/passcode followed by 4-8 digits)
  const ctxRegex = /\b(?:code|otp|pin|passcode|verification|verify|token|confirm)\s*(?:is|:|#|-)?\s*([0-9]{4,8})\b/gi;
  for (const m of combined.matchAll(ctxRegex)) {
    otps.add(m[1]);
    if (otps.size >= MAX_EXTRACT_RESULTS * 2) break;
  }

  // Standalone 6-digit codes (filtering out common years 1990-2039)
  const sixDigit = /\b([0-9]{6})\b/g;
  for (const m of combined.matchAll(sixDigit)) {
    otps.add(m[1]);
    if (otps.size >= MAX_EXTRACT_RESULTS * 2) break;
  }

  // Filter out 4-digit years if any crept in & cap output
  const filteredOtps = [...otps]
    .filter((c) => !(c.length === 4 && Number(c) >= 1990 && Number(c) <= 2039))
    .slice(0, MAX_EXTRACT_RESULTS);

  // Extract ONLY safe public HTTPS verification / activation / confirm URLs (SSRF-hardened)
  const urlRegex = /https?:\/\/[^\s"'<>)\]]+/gi;
  const allUrls = [...combined.matchAll(urlRegex)]
    .map((m) => m[0].replace(/[.,;:!?]+$/, ""))
    .filter(isSafePublicHttpsUrl);
  const verificationLinks = [...new Set(allUrls.filter((u) => /verify|confirm|activate|auth|token|magic|signup|key|reset/i.test(u)))].slice(0, MAX_EXTRACT_RESULTS);

  return {
    otps: filteredOtps,
    verification_links: verificationLinks,
    all_links: [...new Set(allUrls)].slice(0, MAX_EXTRACT_RESULTS),
  };
}

const PROVIDERS_INFO = {
  working_zero_captcha: [
    { id: "tempmail_io", name: "temp-mail.io", domain_style: "rotating non-obvious", auth: "none" },
    { id: "guerrillamail", name: "Guerrilla Mail", domain_style: "@guerrillamailblock.com / @sharklasers.com", auth: "sid_token" },
    { id: "maildrop", name: "Maildrop.cc", domain_style: "<prefix>@maildrop.cc", auth: "none (GraphQL)" },
    { id: "restmail", name: "Restmail.net", domain_style: "<prefix>@restmail.net", auth: "none (Mozilla)" },
  ],
  documented_walls: [
    { id: "mail_tm", status: "empty", reason: "200 OK but hydra:totalItems=0 (0 active domains)" },
    { id: "tempmail_lol", status: "blocked", reason: "403 geo/abuse wall (captcha_required=true)" },
    { id: "dropmail_me", status: "blocked", reason: "403 legacy_token_disabled" },
    { id: "agentmail_to", status: "auth_required", reason: "401 Unauthorized (API key required)" },
    { id: "1secmail_mailgw", status: "down", reason: "Unreachable (URLError)" },
  ],
};

const OPENAPI_SPEC = {
  openapi: "3.1.0",
  info: {
    title: "Agent Mail Rails API",
    version: "0.1.0",
    description: "Deterministic multi-provider programmable email provisioning, inbox polling, and OTP/verification-link extraction for autonomous agents.",
  },
  paths: {
    "/health": { get: { summary: "Service health & provider list" } },
    "/v1/providers": { get: { summary: "Live working email rails & documented real-world walls" } },
    "/v1/inbox/create": { post: { summary: "Provision a real programmable email address with automatic provider fallback" } },
    "/v1/inbox/messages": { get: { summary: "Poll inbox messages with automatic OTP & verification link extraction" } },
    "/v1/otp/extract": { post: { summary: "Deterministically extract OTP codes and verification URLs from raw email text" } },
  },
};

async function provisionTempmailIo() {
  const res = await fetch("https://api.internal.temp-mail.io/api/v3/email/new", {
    method: "POST",
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`tempmail_io HTTP ${res.status}`);
  const data = await res.json();
  if (!data.email) throw new Error("tempmail_io missing email");
  return { ok: true, provider: "tempmail_io", email: data.email, token: data.token || null, sid_token: null };
}

async function provisionGuerrillamail() {
  const res = await fetch("https://api.guerrillamail.com/ajax.php?f=get_email_address", {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`guerrillamail HTTP ${res.status}`);
  const data = await res.json();
  if (!data.email_addr) throw new Error("guerrillamail missing email_addr");
  return { ok: true, provider: "guerrillamail", email: data.email_addr, token: null, sid_token: data.sid_token || null };
}

export function provisionDeterministic(provider, prefix) {
  const sanitized = String(prefix || "").toLowerCase().replace(/[^a-z0-9._-]/g, "").slice(0, 32);
  const clean = sanitized.length >= 2 ? sanitized : cryptoRandomPrefix();
  const domain = provider === "restmail" ? "restmail.net" : "maildrop.cc";
  return { ok: true, provider, email: `${clean}@${domain}`, token: null, sid_token: null };
}

async function fetchInboxMessages(provider, email, sidToken) {
  if (provider === "tempmail_io") {
    const res = await fetch(`https://api.internal.temp-mail.io/api/v3/email/${encodeURIComponent(email)}/messages`, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw new Error(`tempmail_io inbox HTTP ${res.status}`);
    const list = await res.json();
    return (Array.isArray(list) ? list : []).map((m) => {
      const extracted = extractOtpAndLinks(m.body_text || m.body_html || "", m.subject || "");
      return { id: m.id, from: m.from, subject: m.subject, date: m.created_at, body: m.body_text || m.body_html || "", ...extracted };
    });
  }
  if (provider === "guerrillamail") {
    if (!sidToken) throw new Error("guerrillamail requires sid_token");
    const res = await fetch(`https://api.guerrillamail.com/ajax.php?f=get_email_list&offset=0&sid_token=${encodeURIComponent(sidToken)}`, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw new Error(`guerrillamail inbox HTTP ${res.status}`);
    const data = await res.json();
    return (data.list || []).map((m) => {
      const extracted = extractOtpAndLinks(m.mail_body || m.mail_excerpt || "", m.mail_subject || "");
      return { id: String(m.mail_id), from: m.mail_from, subject: m.mail_subject, date: m.mail_date, body: m.mail_body || m.mail_excerpt || "", ...extracted };
    });
  }
  if (provider === "maildrop") {
    const mailbox = email.split("@")[0];
    const res = await fetch("https://api.maildrop.cc/graphql", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ query: `query { inbox(mailbox:${JSON.stringify(mailbox)}) { id headerfrom subject date } }` }),
    });
    if (!res.ok) throw new Error(`maildrop HTTP ${res.status}`);
    const data = await res.json();
    return (data?.data?.inbox || []).map((m) => {
      const extracted = extractOtpAndLinks("", m.subject || "");
      return { id: m.id, from: m.headerfrom, subject: m.subject, date: m.date, body: "", ...extracted };
    });
  }
  if (provider === "restmail") {
    const user = email.split("@")[0];
    const res = await fetch(`https://restmail.net/mail/${encodeURIComponent(user)}`, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw new Error(`restmail HTTP ${res.status}`);
    const list = await res.json();
    return (Array.isArray(list) ? list : []).map((m, idx) => {
      const body = m.text || m.html || "";
      const extracted = extractOtpAndLinks(body, m.subject || "");
      return { id: m.messageId || String(idx), from: m.from?.[0]?.address || "", subject: m.subject || "", date: m.date || "", body, ...extracted };
    });
  }
  throw new Error(`unsupported provider: ${provider}`);
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/health") {
      return json({
        ok: true,
        service: "agent-mail-rails",
        version: "0.1.0",
        providers: ["tempmail_io", "guerrillamail", "maildrop", "restmail"],
      });
    }

    if (request.method === "GET" && path === "/v1/providers") {
      return json({ ok: true, ...PROVIDERS_INFO });
    }

    if (request.method === "GET" && path === "/openapi.json") {
      return json(OPENAPI_SPEC);
    }

    if (request.method === "POST" && path === "/v1/otp/extract") {
      try {
        const raw = await request.text();
        if (raw.length > MAX_BODY_BYTES) {
          return json({ ok: false, error: `payload exceeds ${MAX_BODY_BYTES} bytes` }, 413);
        }
        const body = JSON.parse(raw);
        if (typeof body?.text !== "string") {
          return json({ ok: false, error: "text (string) is required" }, 400);
        }
        return json({ ok: true, ...extractOtpAndLinks(body.text, body.subject || "") });
      } catch (e) {
        return json({ ok: false, error: `invalid JSON: ${e.message}` }, 400);
      }
    }

    if (request.method === "POST" && path === "/v1/inbox/create") {
      let body = {};
      try {
        const raw = await request.text();
        if (raw.trim()) body = JSON.parse(raw);
      } catch (e) {
        return json({ ok: false, error: `invalid JSON: ${e.message}` }, 400);
      }
      const provider = body.provider || "auto";
      try {
        if (provider === "tempmail_io") return json(await provisionTempmailIo());
        if (provider === "guerrillamail") return json(await provisionGuerrillamail());
        if (provider === "maildrop" || provider === "restmail") return json(provisionDeterministic(provider, body.prefix));
        if (provider === "auto") {
          try { return json(await provisionTempmailIo()); } catch (_) {}
          try { return json(await provisionGuerrillamail()); } catch (_) {}
          return json(provisionDeterministic("maildrop", body.prefix));
        }
        return json({ ok: false, error: `unknown provider: ${provider}` }, 400);
      } catch (e) {
        return json({ ok: false, error: e.message }, 502);
      }
    }

    if (request.method === "GET" && path === "/v1/inbox/messages") {
      const provider = url.searchParams.get("provider") || "";
      const email = url.searchParams.get("email") || "";
      const sidToken = url.searchParams.get("sid_token") || "";
      if (!provider || !email) {
        return json({ ok: false, error: "provider and email query params are required" }, 400);
      }
      try {
        const messages = await fetchInboxMessages(provider, email, sidToken);
        return json({ ok: true, provider, email, count: messages.length, messages });
      } catch (e) {
        return json({ ok: false, error: e.message }, 502);
      }
    }

    return json({ ok: false, error: "not_found", endpoints: ["/health", "/v1/providers", "/v1/inbox/create", "/v1/inbox/messages", "/v1/otp/extract", "/openapi.json"] }, 404);
  },
};
