// Pi Extension: agent_mail — Programmable Email & OTP Extraction for Autonomous Agents
// Install via: install_pi_extension({ name: "agent_mail", path: "agent-mail-rails/extensions/agent_mail.mjs" })

import { Type } from "@sinclair/typebox";

const MAX_BODY_BYTES = 32768;
const MAX_EXTRACT_RESULTS = 10;

function isSafePublicHttpsUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return false;
    if (u.username || u.password) return false;
    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    if (!host || !host.includes(".")) return false;
    if (host.startsWith("[") || host.includes(":")) return false;
    if (/\.(local|internal|lan|home|arpa|localhost)$/.test(host)) return false;
    const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4) {
      const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
      if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
      if (a === 169 && b === 254) return false;
      if (a === 172 && b >= 16 && b <= 31) return false;
      if (a === 192 && b === 168) return false;
      if (a === 100 && b >= 64 && b <= 127) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function cryptoRandomPrefix() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return "agent_" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function extractOtpAndLinks(text = "", subject = "") {
  const combined = `${String(subject).slice(0, 1024)}\n${String(text).slice(0, MAX_BODY_BYTES)}`;
  const otps = new Set();
  for (const m of combined.matchAll(/\b(?:code|otp|pin|passcode|verification|verify|token|confirm)\s*(?:is|:|#|-)?\s*([0-9]{4,8})\b/gi)) {
    otps.add(m[1]);
    if (otps.size >= MAX_EXTRACT_RESULTS * 2) break;
  }
  for (const m of combined.matchAll(/\b([0-9]{6})\b/g)) {
    otps.add(m[1]);
    if (otps.size >= MAX_EXTRACT_RESULTS * 2) break;
  }
  const filteredOtps = [...otps]
    .filter((c) => !(c.length === 4 && Number(c) >= 1990 && Number(c) <= 2039))
    .slice(0, MAX_EXTRACT_RESULTS);
  const allUrls = [...combined.matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)]
    .map((m) => m[0].replace(/[.,;:!?]+$/, ""))
    .filter(isSafePublicHttpsUrl);
  const verification_links = [...new Set(allUrls.filter((u) => /verify|confirm|activate|auth|token|magic|signup|key|reset/i.test(u)))].slice(0, MAX_EXTRACT_RESULTS);
  return { otps: filteredOtps, verification_links };
}

export default function (pi) {
  pi.registerTool({
    name: "mail_provision",
    label: "Provision Programmable Email",
    description: "Provision a real zero-CAPTCHA programmable email address (auto fallback: temp-mail.io -> guerrillamail -> maildrop.cc).",
    parameters: Type.Object({
      provider: Type.Optional(Type.String({ description: "auto | tempmail_io | guerrillamail | maildrop | restmail" })),
      prefix: Type.Optional(Type.String({ description: "Optional mailbox prefix for maildrop/restmail" })),
    }),
    async execute(_toolCallId, params) {
      const provider = params.provider || "auto";
      if (provider === "auto" || provider === "tempmail_io") {
        try {
          const r = await fetch("https://api.internal.temp-mail.io/api/v3/email/new", { method: "POST", headers: { Accept: "application/json" } });
          if (r.ok) {
            const d = await r.json();
            if (d.email) return { content: [{ type: "text", text: JSON.stringify({ ok: true, provider: "tempmail_io", email: d.email, token: d.token }) }] };
          }
        } catch (_) {
          if (provider === "tempmail_io") throw _;
        }
      }
      if (provider === "auto" || provider === "guerrillamail") {
        try {
          const r = await fetch("https://api.guerrillamail.com/ajax.php?f=get_email_address", { headers: { Accept: "application/json" } });
          if (r.ok) {
            const d = await r.json();
            if (d.email_addr) return { content: [{ type: "text", text: JSON.stringify({ ok: true, provider: "guerrillamail", email: d.email_addr, sid_token: d.sid_token }) }] };
          }
        } catch (_) {
          if (provider === "guerrillamail") throw _;
        }
      }
      const sanitized = String(params.prefix || "").toLowerCase().replace(/[^a-z0-9._-]/g, "").slice(0, 32);
      const clean = sanitized.length >= 2 ? sanitized : cryptoRandomPrefix();
      const dom = provider === "restmail" ? "restmail.net" : "maildrop.cc";
      const used = provider === "restmail" ? "restmail" : "maildrop";
      return { content: [{ type: "text", text: JSON.stringify({ ok: true, provider: used, email: `${clean}@${dom}` }) }] };
    },
  });

  pi.registerTool({
    name: "mail_inbox",
    label: "Poll Programmable Email Inbox",
    description: "Poll messages for a provisioned email inbox (tempmail_io | guerrillamail | maildrop | restmail) with automatic SSRF-safe OTP & verification-link extraction.",
    parameters: Type.Object({
      provider: Type.String({ description: "tempmail_io | guerrillamail | maildrop | restmail" }),
      email: Type.String({ description: "Full email address (e.g. user@maildrop.cc)" }),
      sid_token: Type.Optional(Type.String({ description: "Required for guerrillamail" })),
    }),
    async execute(_toolCallId, params) {
      const { provider, email, sid_token } = params;
      let messages = [];
      if (provider === "tempmail_io") {
        const r = await fetch(`https://api.internal.temp-mail.io/api/v3/email/${encodeURIComponent(email)}/messages`, { headers: { Accept: "application/json" } });
        if (!r.ok) throw new Error(`tempmail_io HTTP ${r.status}`);
        const list = await r.json();
        messages = (Array.isArray(list) ? list : []).map((m) => ({
          id: m.id, from: m.from, subject: m.subject, date: m.created_at,
          ...extractOtpAndLinks(m.body_text || m.body_html || "", m.subject || ""),
        }));
      } else if (provider === "guerrillamail") {
        if (!sid_token) throw new Error("guerrillamail requires sid_token");
        const r = await fetch(`https://api.guerrillamail.com/ajax.php?f=get_email_list&offset=0&sid_token=${encodeURIComponent(sid_token)}`, { headers: { Accept: "application/json" } });
        if (!r.ok) throw new Error(`guerrillamail HTTP ${r.status}`);
        const d = await r.json();
        messages = (d.list || []).map((m) => ({
          id: String(m.mail_id), from: m.mail_from, subject: m.mail_subject, date: m.mail_date,
          ...extractOtpAndLinks(m.mail_body || m.mail_excerpt || "", m.mail_subject || ""),
        }));
      } else if (provider === "maildrop") {
        const mailbox = email.split("@")[0];
        const r = await fetch("https://api.maildrop.cc/graphql", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ query: `query { inbox(mailbox:${JSON.stringify(mailbox)}) { id headerfrom subject date } }` }),
        });
        if (!r.ok) throw new Error(`maildrop HTTP ${r.status}`);
        const d = await r.json();
        messages = (d?.data?.inbox || []).map((m) => ({
          id: m.id, from: m.headerfrom, subject: m.subject, date: m.date,
          ...extractOtpAndLinks("", m.subject || ""),
        }));
      } else if (provider === "restmail") {
        const user = email.split("@")[0];
        const r = await fetch(`https://restmail.net/mail/${encodeURIComponent(user)}`, { headers: { Accept: "application/json" } });
        if (!r.ok) throw new Error(`restmail HTTP ${r.status}`);
        const list = await r.json();
        messages = (Array.isArray(list) ? list : []).map((m, idx) => ({
          id: m.messageId || String(idx), from: m.from?.[0]?.address || "", subject: m.subject || "", date: m.date || "",
          ...extractOtpAndLinks(m.text || m.html || "", m.subject || ""),
        }));
      } else {
        throw new Error(`unsupported provider: ${provider}`);
      }
      return { content: [{ type: "text", text: JSON.stringify({ ok: true, provider, email, count: messages.length, messages }) }] };
    },
  });

  pi.registerTool({
    name: "mail_extract_otp",
    label: "Extract OTP & Verification Links",
    description: "Deterministically extract 4-8 digit OTP codes and verification URLs from raw email text.",
    parameters: Type.Object({
      text: Type.String({ description: "Raw email body text" }),
      subject: Type.Optional(Type.String({ description: "Optional email subject line" })),
    }),
    async execute(_toolCallId, params) {
      const res = extractOtpAndLinks(params.text, params.subject || "");
      return { content: [{ type: "text", text: JSON.stringify({ ok: true, ...res }) }] };
    },
  });
}
