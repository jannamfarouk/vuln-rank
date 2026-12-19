import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseNikto } from "../src/logic.js";

const base = { host: "10.0.0.5", crit: 1, expo: 1.25 };
const load = (f) => readFileSync(new URL(`./fixtures/nikto/${f}`, import.meta.url), "utf8");
const parse = (f) => parseNikto(load(f), base);
const names = (r) => r.list.map((v) => v.name);
const find = (r, re) => r.list.find((v) => re.test(v.name));

test("old Apache/PHP host: outdated software, phpinfo and wp-config are recognised", () => {
  const r = parse("01_metasploitable2_http.txt");
  assert.equal(r.nohost, false);
  assert.ok(names(r).includes("Outdated software: Apache/2.2.8"));
  assert.ok(names(r).includes("Outdated software: PHP/5.2.4-2ubuntu5.10"));
  assert.equal(find(r, /phpinfo/).cvss, 5.3);
  assert.equal(find(r, /wp-config/).cvss, 7.5);
});

test("sensitive file names have no trailing colon", () => {
  const r = parse("01_metasploitable2_http.txt");
  assert.ok(names(r).includes("Sensitive or default file found: /phpMyAdmin/"));
  for (const n of names(r)) assert.doesNotMatch(n, /:$/);
});

test("Apache 2.4.49 is ranked critical with an exploit", () => {
  const v = find(parse("02_apache_2449_traversal.txt"), /2\.4\.49/);
  assert.equal(v.cvss, 9.8);
  assert.equal(v.expl, true);
});

test("Target Port 443 is used for every finding on an HTTPS scan", () => {
  const r = parse("03_https_weak_tls.txt");
  assert.ok(r.list.length > 0);
  for (const v of r.list) {
    assert.equal(v.port, 443, v.name);
    assert.equal(v.svc, "HTTPS", v.name);
  }
  assert.ok(find(r, /Heartbleed/));
});

test("all dangerous HTTP methods on the line are reported", () => {
  const v = find(parse("04_iis_shellshock_mix.txt"), /Dangerous HTTP method/);
  assert.equal(v.name, "Dangerous HTTP method enabled (TRACE, PUT, DELETE)");
});

test("Shellshock is detected", () => {
  assert.equal(find(parse("04_iis_shellshock_mix.txt"), /Shellshock/).cvss, 9.8);
});

test("0 hosts tested gives no findings", () => {
  const r = parse("05_no_host_found.txt");
  assert.deepEqual(r, { list: [], nohost: true });
});

test("scanner ERROR lines are not turned into findings", () => {
  const r = parse("06_unreachable_with_error.txt");
  assert.deepEqual(r, { list: [], nohost: true });
});

test("10 host(s) tested is not mistaken for 0 hosts", () => {
  assert.equal(parseNikto("+ Server: nginx/1.20.0\n+ 10 host(s) tested", base).nohost, false);
});

test("port defaults to 80 when no Target Port line is pasted", () => {
  const r = parseNikto("+ Server: Apache/2.4.29", base);
  assert.equal(r.list[0].port, 80);
  assert.equal(r.list[0].svc, "HTTP");
});
