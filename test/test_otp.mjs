import test from "node:test";
import assert from "node:assert/strict";
import worker, { extractOtpAndLinks } from "../worker/index.js";

test("extractOtpAndLinks extracts 6-digit OTP and verification link while ignoring years", () => {
  const res = extractOtpAndLinks(
    "Welcome in 2026! Your verification code is 482910. Click https://example.com/verify?token=abc123 to confirm.",
    "Verify your account"
  );
  assert.deepEqual(res.otps, ["482910"]);
  assert.deepEqual(res.verification_links, ["https://example.com/verify?token=abc123"]);
});

test("extractOtpAndLinks extracts contextual 4-digit PIN but ignores 4-digit year", () => {
  const res = extractOtpAndLinks("Copyright 2025. Your PIN: 7391.", "Login PIN");
  assert.deepEqual(res.otps, ["7391"]);
});

test("Worker GET /health returns 200 and providers", async () => {
  const res = await worker.fetch(new Request("https://example.workers.dev/health"));
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.ok(body.providers.includes("tempmail_io"));
});

test("Worker GET /v1/providers returns working rails and walls", async () => {
  const res = await worker.fetch(new Request("https://example.workers.dev/v1/providers"));
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.working_zero_captcha.length, 4);
  assert.equal(body.documented_walls.length, 5);
});

test("Worker POST /v1/otp/extract validates input and extracts OTP", async () => {
  const bad = await worker.fetch(new Request("https://example.workers.dev/v1/otp/extract", { method: "POST", body: "{}" }));
  assert.equal(bad.status, 400);

  const ok = await worker.fetch(
    new Request("https://example.workers.dev/v1/otp/extract", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "OTP: 991204", subject: "Auth" }),
    })
  );
  assert.equal(ok.status, 200);
  const body = await ok.json();
  assert.deepEqual(body.otps, ["991204"]);
});

test("Worker GET /openapi.json returns OpenAPI 3.1", async () => {
  const res = await worker.fetch(new Request("https://example.workers.dev/openapi.json"));
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.openapi, "3.1.0");
});
