import { SEVS, sev } from "../logic.js";

function Donut({ counts, total }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  let offset = 0;
  return (
    <svg viewBox="0 0 140 140" className="donut" role="img" aria-label={`${total} active findings by severity`}>
      <circle cx="70" cy="70" r={r} className="donut-track" />
      {total > 0 &&
        SEVS.map((s) => {
          if (!counts[s]) return null;
          const len = (counts[s] / total) * c;
          const el = (
            <circle
              key={s}
              cx="70"
              cy="70"
              r={r}
              className={"donut-seg " + s}
              strokeDasharray={`${Math.max(len - 2, 0)} ${c - Math.max(len - 2, 0)}`}
              strokeDashoffset={-offset}
              transform="rotate(-90 70 70)"
            />
          );
          offset += len;
          return el;
        })}
      <text x="70" y="68" textAnchor="middle" className="donut-n">{total}</text>
      <text x="70" y="86" textAnchor="middle" className="donut-l">active</text>
    </svg>
  );
}

export default function Overview({ items }) {
  const act = items.filter((v) => v.status !== "False positive");
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, None: 0 };
  act.forEach((v) => counts[sev(v.cvss)]++);

  const stats = [
    { label: "Findings", value: act.length, tone: "" },
    { label: "Critical", value: counts.Critical, tone: "Critical" },
    { label: "High", value: counts.High, tone: "High" },
    { label: "Exploit available", value: act.filter((v) => v.expl).length, tone: "Medium" },
    { label: "Unverified", value: act.filter((v) => v.status === "Unverified").length, tone: "" },
  ];

  return (
    <section className="overview">
      <div className="stats">
        {stats.map((s) => (
          <div key={s.label} className={"stat " + s.tone}>
            <b>{s.value}</b>
            <span>{s.label}</span>
          </div>
        ))}
      </div>
      <div className="card mix">
        <Donut counts={counts} total={act.length} />
        <div>
          <h2>Severity mix</h2>
          <ul className="legend">
            {SEVS.map((s) => (
              <li key={s} className={s}>
                <span className="dot" />
                {s}
                <b>{counts[s]}</b>
              </li>
            ))}
          </ul>
          {!act.length && <p className="muted small">No data yet. Import a scan to get started.</p>}
        </div>
      </div>
    </section>
  );
}
