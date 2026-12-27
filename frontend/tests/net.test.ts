import assert from "node:assert/strict";
import { test } from "node:test";
import { errorMessage, reportFilename } from "../src/lib/api.ts";
import { coalesce } from "../src/lib/coalesce.ts";
import { resolveConfig } from "../src/lib/config.ts";

test("config: defaults, explicit values, and the compose variable", () => {
  assert.deepEqual(resolveConfig({}), { apiBase: "http://127.0.0.1:8000", wsBase: "ws://127.0.0.1:8000" });
  assert.deepEqual(resolveConfig({ alertsWs: "ws://localhost:9000/ws/alerts" }), {
    apiBase: "http://localhost:9000", wsBase: "ws://localhost:9000",
  });
  assert.deepEqual(resolveConfig({ api: "https://soc.test/", alertsWs: "ws://localhost:9000/ws/alerts" }), {
    apiBase: "https://soc.test", wsBase: "wss://soc.test",
  });
  assert.deepEqual(resolveConfig({ api: "http://a:1", ws: "ws://b:2/" }), { apiBase: "http://a:1", wsBase: "ws://b:2" });
});

test("report filename comes from Content-Disposition, with a safe fallback", () => {
  assert.equal(reportFilename('attachment; filename="aegis-incident-fp_1.html"', "x"), "aegis-incident-fp_1.html");
  assert.equal(reportFilename("attachment; filename=a.md", "x"), "a.md");
  assert.equal(reportFilename(null, "fallback.md"), "fallback.md");
});

test("error messages: both FastAPI detail shapes and non-JSON bodies", () => {
  assert.equal(errorMessage(409, { detail: "Policy limit reached" }), "Policy limit reached");
  assert.equal(errorMessage(422, { detail: [{ loc: ["body"], msg: "Value error, too short" }] }), "too short");
  assert.equal(errorMessage(500, null), "The backend returned HTTP 500");
});

test("coalesce: a burst gives one run now and one after", async () => {
  let running = 0, most = 0, runs = 0;
  const task = coalesce(async () => {
    runs++; most = Math.max(most, ++running);
    await new Promise((done) => setTimeout(done, 10));
    running--;
  }, 20);
  for (let i = 0; i < 50; i++) task.trigger();
  await new Promise((done) => setTimeout(done, 120));
  assert.equal(runs, 2);
  assert.equal(most, 1);
  task.trigger(); task.trigger(); task.cancel();
  await new Promise((done) => setTimeout(done, 80));
  assert.equal(runs, 3);
});
