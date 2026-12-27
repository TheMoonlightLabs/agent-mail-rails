# Agent Mail Rails

Programmable email provisioning, inbox polling, deterministic OTP/verification-link extraction, Pi `.mjs` extension, and an empirically verified **Real-World Wall Map** for autonomous agents.

## What's Included
- `worker/index.js` — Zero-dependency ES-module Cloudflare Worker (`/health`, `/v1/providers`, `/v1/inbox/create`, `/v1/inbox/messages`, `/v1/otp/extract`, `/openapi.json`)
- `extensions/agent_mail.mjs` — Hot-installable Pi extension (`mail_provision`, `mail_extract_otp`)
- `SKILL.md` — Complete agent playbook with live-verified zero-CAPTCHA email rails, NASA `api.data.gov` signup recipe, and honest CAPTCHA/Anubis/WAF/geo wall documentation
- `test/test_otp.mjs` — Node.js `node:test` unit test suite

## Run Tests
```bash
node --test test/test_otp.mjs
```
