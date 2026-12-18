import { useMemo, useState } from "react";
import { LIB } from "../data.js";
import { mk, exists, sev } from "../logic.js";
import { CritSelect, ExpoSelect } from "./Selects.jsx";

const CATS = ["All", ...Array.from(new Set(LIB.map((e) => e[6])))];

export default function Library({ items, setItems, host, setHost, notify }) {
  const [q, setQ] = useState("");
  const [cat, setCat] = useState("All");
  const [crit, setCrit] = useState("1");
  const [expo, setExpo] = useState("1");

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return LIB.filter(
      (e) => (cat === "All" || e[6] === cat) && (!needle || `${e[0]} ${e[1]} ${e[2]}`.toLowerCase().includes(needle))
    );
  }, [q, cat]);

  const add = (e) => {
    const h = host.trim();
    if (!h) return notify("Enter a host for the added items first.", "err");
    const v = mk({
      id: e[0], name: e[1], svc: e[2], port: e[3], cvss: e[4], expl: e[5], fix: e[7], verify: e[8],
      host: h, crit: parseFloat(crit), expo: parseFloat(expo),
      evid: `Added from the library (${e[6]}). Confirm with a scan.`,
    });
    if (exists(items, v)) return notify("Already in the dashboard for that host.", "err");
    setItems([...items, v]);
    notify("Added: " + e[1]);
  };

  return (
    <div>
      <div className="grid">
        <label>Search<input value={q} onChange={(e) => setQ(e.target.value)} placeholder="smb, apache, CVE-2014" /></label>
        <label>
          Category
          <select value={cat} onChange={(e) => setCat(e.target.value)}>
            {CATS.map((c) => <option key={c}>{c}</option>)}
          </select>
        </label>
        <label>Host for added items<input value={host} onChange={(e) => setHost(e.target.value)} placeholder="192.168.1.10" maxLength={60} /></label>
        <CritSelect value={crit} onChange={setCrit} />
        <ExpoSelect value={expo} onChange={setExpo} />
      </div>
      <p className="muted small count">{rows.length} of {LIB.length} famous vulnerabilities</p>
      <div className="liblist">
        {!rows.length && <div className="empty">No matches.</div>}
        {rows.map((e) => {
          const s = sev(e[4]);
          return (
            <div key={e[0] + e[1]} className={"lib " + s}>
              <div className="ft">
                <b>{e[1]}</b>
                <span>{e[0]} · {e[2]}{e[3] ? " / " + e[3] : ""} · {e[6]}</span>
              </div>
              <span className="chip">{e[4].toFixed(1)} {s}</span>
              <span className="chip g">{e[5] ? "Exploit: yes" : "Exploit: no"}</span>
              <button className="btn sm" type="button" onClick={() => add(e)}>Add</button>
            </div>
          );
        })}
      </div>
      <p className="muted small">
        Reference values: confirm each CVSS score on NVD before reporting. Entries marked “typical” vary per instance.
        “Exploit: yes” means a public exploit or Metasploit module is known.
      </p>
    </div>
  );
}
