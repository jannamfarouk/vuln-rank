import { useEffect, useRef, useState } from "react";
import { SEVS, REC, sev, score, tier, findingKey, buildReport, buildCsv } from "../logic.js";

function Finding({ v, rank, open, onToggle, onUpdate, onRemove }) {
  const s = sev(v.cvss);
  const sc = score(v);
  const t = tier(sc);
  const fp = v.status === "False positive";

  return (
    <article className={`finding ${s}${fp ? " fp" : ""}${open ? " open" : ""}`}>
      <button type="button" className="fh" onClick={onToggle} aria-expanded={open}>
        <span className="rk">{fp ? "–" : rank}</span>
        <span className="ft">
          <b>{v.name}</b>
          <span>{v.id} · {v.host}{v.port ? ":" + v.port : ""} · {v.svc}</span>
        </span>
        <span className="chip">{v.cvss.toFixed(1)} {s}</span>
        <span className="pr">
          <small>{fp ? "Excluded" : `${t[0]} ${t[1]} · ${sc.toFixed(1)}`}</small>
          <span className="bar"><i style={{ width: Math.min(100, (sc / 18) * 100) + "%" }} /></span>
        </span>
        <span className="chip g">{v.expl ? "Exploit: yes" : "Exploit: no"}</span>
        <span className={"chip g st-" + v.status.replace(/\s/g, "")}>{v.status}</span>
        <span className="caret" aria-hidden="true">▾</span>
      </button>
      {open && (
        <div className="fd">
          <h4>Evidence</h4>
          <pre>{v.evid || "None recorded."}</pre>
          <h4>Recommended fix</h4>
          <div>{v.fix || REC[s]}</div>
          <h4>Verify (Nmap NSE or manual)</h4>
          <pre>{v.verify ? v.verify.replace(/TARGET/g, v.host) : "N/A"}</pre>
          <h4>Timeline guidance</h4>
          <div>{REC[s] + (v.expl && s !== "Critical" ? " A public exploit exists, so consider moving this up." : "")}</div>
          <div className="row">
            <label className="chk">
              <input type="checkbox" checked={v.expl} onChange={(e) => onUpdate({ expl: e.target.checked })} /> Public exploit exists
            </label>
            <label className="inline">
              Status
              <select value={v.status} onChange={(e) => onUpdate({ status: e.target.value })}>
                <option>Unverified</option>
                <option>Verified</option>
                <option>False positive</option>
              </select>
            </label>
            <button type="button" className="btn danger sm" onClick={onRemove}>Remove</button>
          </div>
        </div>
      )}
    </article>
  );
}

export default function Findings({ items, setItems, notify }) {
  const [filter, setFilter] = useState("All");
  const [open, setOpen] = useState({});
  const [out, setOut] = useState("");
  const [outKind, setOutKind] = useState("");
  const [armed, setArmed] = useState(false);
  const outRef = useRef(null);

  useEffect(() => {
    if (!armed) return;
    const id = setTimeout(() => setArmed(false), 3000);
    return () => clearTimeout(id);
  }, [armed]);

  const act = items.filter((v) => v.status !== "False positive");
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, None: 0 };
  act.forEach((v) => counts[sev(v.cvss)]++);

  const ranked = [...act].sort((a, b) => score(b) - score(a) || b.cvss - a.cvss);
  const rank = new Map(ranked.map((v, i) => [findingKey(v), i + 1]));

  const rows = [...items]
    .sort((a, b) => {
      const fa = a.status === "False positive";
      const fb = b.status === "False positive";
      return fa - fb || score(b) - score(a) || b.cvss - a.cvss;
    })
    .filter((v) => filter === "All" || sev(v.cvss) === filter);

  const update = (v, patch) => setItems(items.map((o) => (o === v ? { ...o, ...patch } : o)));

  const showOut = (text, kind) => {
    setOut(text);
    setOutKind(kind);
    setTimeout(() => outRef.current && outRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" }), 0);
  };

  const report = () => (act.length ? showOut(buildReport(items), "report") : notify("Nothing to report yet.", "err"));
  const csv = () => (act.length ? showOut(buildCsv(items), "csv") : notify("Nothing to export.", "err"));

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(out);
      notify("Copied to clipboard.");
    } catch {
      outRef.current && outRef.current.select();
      notify("Press Ctrl/Cmd+C to copy the selected text.");
    }
  };

  const download = () => {
    const isCsv = outKind === "csv";
    const blob = new Blob([out], { type: isCsv ? "text/csv" : "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = isCsv ? "vulnrank-findings.csv" : "vulnrank-report.md";
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const clear = () => {
    if (!armed) return setArmed(true);
    setItems([]);
    setOpen({});
    setOut("");
    setArmed(false);
  };

  return (
    <>
      <div className="section-head">
        <h2>Prioritized findings</h2>
        <small>{rows.length} shown</small>
      </div>
      <div className="tabs" role="tablist">
        {["All", ...SEVS].map((s) => (
          <button key={s} type="button" role="tab" aria-selected={s === filter} className={"tab" + (s === filter ? " on" : "")} onClick={() => setFilter(s)}>
            {s}{s !== "All" && <span className="tab-n">{counts[s]}</span>}
          </button>
        ))}
      </div>

      <div className="list">
        {!rows.length ? (
          <div className="empty">
            <div className="empty-ico" aria-hidden="true">◎</div>
            No findings yet. Paste a Nikto scan, add one manually, or pick from the famous vulnerabilities.
          </div>
        ) : (
          rows.map((v) => {
            const k = findingKey(v);
            return (
              <Finding
                key={k}
                v={v}
                rank={rank.get(k)}
                open={!!open[k]}
                onToggle={() => setOpen({ ...open, [k]: !open[k] })}
                onUpdate={(p) => update(v, p)}
                onRemove={() => setItems(items.filter((o) => o !== v))}
              />
            );
          })
        )}
      </div>

      <div className="row">
        <button className="btn pri" type="button" onClick={report}>Generate report</button>
        <button className="btn" type="button" onClick={csv}>Export CSV</button>
        <span className="spacer" />
        <button className={"btn danger" + (armed ? " armed" : "")} type="button" onClick={clear} disabled={!items.length}>
          {armed ? "Click again to confirm" : "Clear all"}
        </button>
      </div>

      {out && (
        <div className="out">
          <div className="out-bar">
            <b>{outKind === "csv" ? "CSV export" : "Markdown report"}</b>
            <span className="spacer" />
            <button className="btn sm" type="button" onClick={copy}>Copy</button>
            <button className="btn sm" type="button" onClick={download}>Download</button>
            <button className="btn sm" type="button" onClick={() => setOut("")}>Close</button>
          </div>
          <textarea ref={outRef} className="mono" readOnly value={out} />
        </div>
      )}
    </>
  );
}
