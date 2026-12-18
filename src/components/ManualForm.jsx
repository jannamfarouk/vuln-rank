import { useState } from "react";
import { SAMPLE } from "../data.js";
import { mk, exists } from "../logic.js";
import { CritSelect, ExpoSelect } from "./Selects.jsx";

const EMPTY = { name: "", vid: "", host: "", svc: "", port: "", cvss: "", crit: "1", expo: "1", expl: false, evid: "", fix: "" };

export default function ManualForm({ items, setItems, notify }) {
  const [f, setF] = useState(EMPTY);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });

  const submit = (e) => {
    e.preventDefault();
    const c = parseFloat(f.cvss);
    if (isNaN(c) || c < 0 || c > 10) return notify("CVSS score must be from 0.0 to 10.0.", "err");
    const v = mk({
      name: f.name.trim(),
      id: f.vid.trim(),
      host: f.host.trim(),
      svc: f.svc.trim(),
      port: parseInt(f.port, 10) || "",
      cvss: c,
      crit: parseFloat(f.crit),
      expo: parseFloat(f.expo),
      expl: f.expl,
      evid: f.evid.trim(),
      fix: f.fix.trim(),
    });
    if (exists(items, v)) return notify("That finding is already recorded for this host and port.", "err");
    setItems([...items, v]);
    setF(EMPTY);
    notify("Added.");
  };

  const loadSamples = () => {
    const fresh = [];
    SAMPLE.forEach((o) => {
      const v = mk(o);
      if (!exists(items, v)) fresh.push(v);
    });
    setItems([...items, ...fresh]);
    notify("Sample vulnerabilities loaded. CVSS values are NVD v3.x base scores; confirm them before reporting.");
  };

  return (
    <form onSubmit={submit} autoComplete="off">
      <div className="grid">
        <label>Name<input required maxLength={90} value={f.name} onChange={set("name")} placeholder="SMBv1 remote code execution" /></label>
        <label>CVE / ID<input maxLength={30} value={f.vid} onChange={set("vid")} placeholder="CVE-2017-0144" /></label>
        <label>Host<input required maxLength={60} value={f.host} onChange={set("host")} placeholder="192.168.1.20" /></label>
        <label>Service<input maxLength={30} value={f.svc} onChange={set("svc")} placeholder="SMB" /></label>
        <label>Port<input type="number" min={1} max={65535} value={f.port} onChange={set("port")} placeholder="445" /></label>
        <label>CVSS base score (0 to 10)<input type="number" step="0.1" min={0} max={10} required value={f.cvss} onChange={set("cvss")} /></label>
        <CritSelect value={f.crit} onChange={(v) => setF({ ...f, crit: v })} />
        <ExpoSelect value={f.expo} onChange={(v) => setF({ ...f, expo: v })} />
        <label className="chk">
          <input type="checkbox" checked={f.expl} onChange={set("expl")} /> Public exploit exists (searchsploit)
        </label>
      </div>
      <label className="block">Evidence (scan output)<textarea className="mono short" value={f.evid} onChange={set("evid")} /></label>
      <label className="block">Recommended fix<input maxLength={200} value={f.fix} onChange={set("fix")} placeholder="Leave blank for a default based on severity" /></label>
      <div className="row">
        <button className="btn pri" type="submit">Add finding</button>
        <button className="btn" type="button" onClick={loadSamples}>Load sample vulnerabilities</button>
      </div>
    </form>
  );
}
