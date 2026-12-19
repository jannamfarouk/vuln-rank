// Scoring, parsing and report helpers (ported from the original single-file dashboard).

export const SEVS = ["Critical", "High", "Medium", "Low"];

export const sev = (s) =>
  s >= 9 ? "Critical" : s >= 7 ? "High" : s >= 4 ? "Medium" : s > 0 ? "Low" : "None";

export const score = (v) => v.cvss * v.crit * v.expo * (v.expl ? 1.2 : 1);

export const tier = (s) =>
  s >= 12 ? ["P1", "Fix first"] : s >= 8 ? ["P2", "Fix soon"] : s >= 4 ? ["P3", "Planned"] : ["P4", "Backlog"];

export const REC = {
  Critical: "Fix within 24 to 72 hours. Patch, or isolate the asset until patched.",
  High: "Remediate within 7 to 14 days. Patch or add a compensating control such as a WAF rule or network restriction.",
  Medium: "Schedule in the next maintenance cycle (30 to 60 days) and monitor.",
  Low: "Fix when convenient (90 or more days) or document the accepted risk.",
  None: "Informational. Record it and take no action.",
};

export const findingKey = (v) => `${v.name}|${v.host}|${v.port}`;

export const mk = (o) => ({
  id: o.id || "N/A",
  name: o.name,
  host: o.host || "unknown",
  svc: o.svc || "HTTP",
  port: o.port || "",
  cvss: Math.round(o.cvss * 10) / 10,
  crit: o.crit || 1,
  expo: o.expo || 1,
  expl: !!o.expl,
  status: o.status || "Unverified",
  evid: o.evid || "",
  fix: o.fix || "",
  verify: o.verify || "",
});

export const exists = (items, v) =>
  items.some((o) => o.name === v.name && o.host === v.host && o.port === v.port);

export const rankedActive = (items) =>
  items
    .filter((v) => v.status !== "False positive")
    .sort((a, b) => score(b) - score(a) || b.cvss - a.cvss);

/* ---------- Nikto parser ---------- */

const VT = "nmap -sV -p 80,443 TARGET";

const RULES = [
  [/Apache\/2\.4\.(49|50)\b/, () => ({ name: "Apache 2.4.49/2.4.50 path traversal and RCE", id: "CVE-2021-41773 / CVE-2021-42013", cvss: 9.8, expl: true, fix: "Upgrade Apache to 2.4.51 or later.", verify: VT })],
  [/Shellshock|CVE-2014-6271/i, () => ({ name: "Shellshock (bash command injection via CGI)", id: "CVE-2014-6271", cvss: 9.8, expl: true, fix: "Update bash. Remove or disable CGI scripts that call bash.", verify: "nmap -sV --script http-shellshock --script-args uri=/cgi-bin/test.sh -p 80 TARGET" })],
  [/Heartbleed|CVE-2014-0160/i, () => ({ name: "Heartbleed (OpenSSL memory disclosure)", id: "CVE-2014-0160", cvss: 7.5, expl: true, port: 443, svc: "HTTPS", fix: "Update OpenSSL, then replace certificates and private keys.", verify: "nmap -p 443 --script ssl-heartbleed TARGET" })],
  [/Server:\s*((Apache|nginx|Microsoft-IIS)\/[\d.]+)/i, (m) => ({ name: "Server version disclosed: " + m[1], cvss: 5.3, fix: "Update to a supported version and hide the banner (for example ServerTokens Prod). Check the version against known CVEs.", verify: VT })],
  [/Allowed HTTP Methods.*\b(TRACE|PUT|DELETE)\b/i, (m) => {
    const found = [...new Set((m.input.split(/Allowed HTTP Methods/i)[1].match(/\b(TRACE|PUT|DELETE)\b/gi) || []).map((x) => x.toUpperCase()))];
    return { name: "Dangerous HTTP method enabled (" + found.join(", ") + ")", cvss: 5.3, fix: "Disable unneeded methods; allow only GET, POST and HEAD.", verify: "nmap -p 80 --script http-methods TARGET" };
  }],
  [/server-status/i, () => ({ name: "/server-status page accessible (information leak)", cvss: 5.3, fix: "Restrict mod_status to localhost or disable it.", verify: "curl -i http://TARGET/server-status" })],
  [/Directory indexing/i, () => ({ name: "Directory indexing enabled", cvss: 5.3, fix: "Disable directory listing (Options -Indexes).", verify: "curl -i http://TARGET/images/" })],
  [/weak SSL|SSLv[23]|TLSv?1\.[01]\b/i, () => ({ name: "Weak SSL/TLS versions supported", cvss: 5.9, port: 443, svc: "HTTPS", fix: "Disable SSLv2, SSLv3, TLS 1.0 and 1.1. Allow TLS 1.2 or newer.", verify: "nmap -p 443 --script ssl-enum-ciphers TARGET" })],
  [/X-Frame-Options/i, () => ({ name: "X-Frame-Options header missing (clickjacking)", cvss: 4.3, fix: "Add X-Frame-Options or a CSP frame-ancestors directive.", verify: "curl -I http://TARGET" })],
  [/Strict-Transport-Security/i, () => ({ name: "HSTS header missing (HTTPS downgrade risk)", cvss: 4.8, port: 443, svc: "HTTPS", fix: "Send a Strict-Transport-Security header over HTTPS.", verify: "curl -I https://TARGET" })],
  [/X-Content-Type-Options/i, () => ({ name: "X-Content-Type-Options header missing", cvss: 3.1, fix: "Add X-Content-Type-Options: nosniff.", verify: "curl -I http://TARGET" })],
  [/phpinfo/i, () => ({ name: "phpinfo() page exposed (information leak)", cvss: 5.3, fix: "Delete phpinfo.php or any page that calls phpinfo() from the web root.", verify: "curl -i http://TARGET/phpinfo.php" })],
  [/(\S*wp-config\S*?):?\s/i, (m) => ({ name: "WordPress config backup exposed: " + m[1].replace(/:$/, ""), cvss: 7.5, fix: "Delete the backup file and change the database password and WordPress keys.", verify: "curl -i \"http://TARGET" + m[1].replace(/:$/, "").replace(/#/g, "%23") + "\"" })],
  [/^(\S+\/[\d.]+\S*) appears to be outdated/i, (m) => ({ name: "Outdated software: " + m[1], cvss: 5.3, fix: "Upgrade to a supported release and check the old version against known CVEs.", verify: VT })],
  [/XSS|cross.site scripting/i, () => ({ name: "Cross-site scripting (XSS)", cvss: 6.1, fix: "Validate input and encode output.", verify: "Manually test the reported parameter in a lab browser." })],
  [/(\/(phpmyadmin|admin|backup|\.git|\.env|config)[^\s:]*)/i, (m) => ({ name: "Sensitive or default file found: " + m[1], cvss: 5.3, fix: "Remove or restrict the path and rotate any exposed credentials.", verify: "curl -i http://TARGET" + m[1] })],
];

export function parseNikto(text, base) {
  const out = [];
  let nohost = false;
  let port = 80;
  text.split(/\r?\n/).forEach((raw) => {
    const line = raw.trim();
    if (line.charAt(0) !== "+") return;
    const l = line.replace(/^\+\s*/, "");
    if (!l) return;
    if (/^0 host\(s\) tested/i.test(l)) {
      nohost = true;
      return;
    }
    const tp = l.match(/^Target Port:\s*(\d+)/i);
    if (tp) {
      port = parseInt(tp[1], 10);
      return;
    }
    // Scanner errors and "no web server" notes are not findings.
    if (/^(ERROR\b|No web server found)/i.test(l)) return;
    if (/^(Target|Start Time|End Time|Scan terminated|\d+ requests|\d+ host|No CGI|SSL Info|Subject|Ciphers|Issuer|Multiple IPs)/i.test(l)) return;
    let r = null;
    for (const [re, fn] of RULES) {
      const m = l.match(re);
      if (m) {
        r = fn(m);
        break;
      }
    }
    if (!r) {
      const c = l.match(/CVE-\d{4}-\d{4,7}/i);
      r = {
        name: (c ? "Reported " + c[0].toUpperCase() : "Review manually") + ": " + l.slice(0, 70),
        id: c ? c[0].toUpperCase() : "N/A",
        cvss: c ? 5 : 3,
        fix: "Look up the finding on NVD and confirm the CVSS score. Then pick a fix.",
        verify: VT,
      };
    }
    r.host = base.host;
    r.crit = base.crit;
    r.expo = base.expo;
    r.evid = "+ " + l;
    r.port = r.port || port;
    if (!r.svc && (r.port === 443 || r.port === 8443)) r.svc = "HTTPS";
    out.push(mk(r));
  });
  return { list: out, nohost };
}

/* ---------- Report + CSV ---------- */

export function buildReport(items) {
  const r = rankedActive([...items]);
  let t = "# Vulnerability Assessment Findings\n\nRanked by priority score (CVSS x criticality x exposure x exploit).\n\n";
  r.forEach((v, i) => {
    const s = sev(v.cvss);
    const sc = score(v);
    const p = tier(sc);
    t +=
      `## ${i + 1}. ${v.name} (${v.id})\n` +
      `- Affected service and port: ${v.svc}${v.port ? " / " + v.port : ""} on ${v.host}\n` +
      `- CVSS severity: ${v.cvss.toFixed(1)} (${s})\n` +
      `- Evidence: ${v.evid || "N/A"}\n` +
      `- Exploit available: ${v.expl ? "Yes" : "No"}\n` +
      `- Recommended fix: ${v.fix || REC[s]}\n` +
      `- Verification: ${v.verify ? v.verify.replace(/TARGET/g, v.host) : "N/A"} (${v.status})\n` +
      `- Priority: ${p[0]} ${p[1]} (score ${sc.toFixed(1)})\n\n`;
  });
  return t;
}

export function buildCsv(items) {
  const r = rankedActive([...items]);
  const q = (s) => {
    s = String(s);
    if (/^[=+\-@]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const rows = [["Rank", "Name", "ID", "Host", "Service", "Port", "CVSS", "Severity", "Exploit", "Status", "Priority score", "Tier", "Fix"]];
  r.forEach((v, i) =>
    rows.push([i + 1, v.name, v.id, v.host, v.svc, v.port, v.cvss.toFixed(1), sev(v.cvss), v.expl ? "Yes" : "No", v.status, score(v).toFixed(1), tier(score(v))[0], v.fix || REC[sev(v.cvss)]])
  );
  return rows.map((x) => x.map(q).join(",")).join("\n");
}
