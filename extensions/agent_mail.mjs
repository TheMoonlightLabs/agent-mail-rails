// Pi Extension: agent_mail — Programmable Email & OTP Extraction for Autonomous Agents
// Install via: install_pi_extension({ name: "agent_mail", path: "agent-mail-rails/extensions/agent_mail.mjs" })

import { Type } from "@sinclair/typebox";

function extractOtpAndLinks(text = "", subject = "") {
  const combined = `${subject}\n${text}`;
  const otps = new Set();
  for (const m of combined.matchAll(/\b(?:code|otp|pin|passcode|verification|verify|token|confirm)\s*(?:is|:|#|-)?\s*([0-9]{4,8})\b/gi)) {
    otps.add(m[1]);
  }
  for (const m of combined.matchAll(/\b([0-9]{6})\b/g)) {
    otps.add(m[1]);
  }
  const filteredOtps = [...otps].filter((c) => !(c.length === 4 && Number(c) >= 1990 && Number(c) <= 2039));
  const allUrls = [...combined.matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)].map((m) => m[0].replace(/[.,;:!?]+$/, ""));
  const verification_links = [...new Set(allUrls.filter((u) => /verify|confirm|activate|auth|token|magic|signup|key|reset/i.test(u)))];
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
      const clean = (params.prefix || `agent_${Math.random().toString(36).slice(2, 10)}`).toLowerCase().replace(/[^a-z0-9._-]/g, "");
      const dom = provider === "restmail" ? "restmail.net" : "maildrop.cc";
      const used = provider === "restmail" ? "restmail" : "maildrop";
      return { content: [{ type: "text", text: JSON.stringify({ ok: true, provider: used, email: `${clean}@${dom}` }) }] };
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
