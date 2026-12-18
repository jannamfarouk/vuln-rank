import { useEffect, useRef, useState } from "react";
import Header from "./components/Header.jsx";
import Overview from "./components/Overview.jsx";
import NiktoImport from "./components/NiktoImport.jsx";
import ManualForm from "./components/ManualForm.jsx";
import Library from "./components/Library.jsx";
import Findings from "./components/Findings.jsx";
import Method from "./components/Method.jsx";

const KEY = "vulnrank.v2";
const THEME_KEY = "vulnrank.theme";

function loadItems() {
  try {
    const a = JSON.parse(localStorage.getItem(KEY));
    return Array.isArray(a) ? a : [];
  } catch {
    return [];
  }
}

function initialTheme() {
  try {
    const t = localStorage.getItem(THEME_KEY);
    if (t) return t;
  } catch {}
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

const TABS = [
  ["nikto", "Nikto scan"],
  ["manual", "Manual entry"],
  ["library", "Famous vulnerabilities"],
];

export default function App() {
  const [items, setItems] = useState(loadItems);
  const [theme, setTheme] = useState(initialTheme);
  const [tab, setTab] = useState("nikto");
  const [host, setHost] = useState("");
  const [toast, setToast] = useState(null);
  const importRef = useRef(null);
  const findingsRef = useRef(null);
  const toastTimer = useRef(null);

  useEffect(() => {
    try { localStorage.setItem(KEY, JSON.stringify(items)); } catch {}
  }, [items]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem(THEME_KEY, theme); } catch {}
  }, [theme]);

  const notify = (text, kind = "ok") => {
    clearTimeout(toastTimer.current);
    setToast({ text, kind });
    toastTimer.current = setTimeout(() => setToast(null), 5000);
  };

  const goto = (where) => {
    if (where === "library") setTab("library");
    if (where === "import") setTab("nikto");
    const ref = where === "findings" ? findingsRef : importRef;
    setTimeout(() => ref.current && ref.current.scrollIntoView({ behavior: "smooth", block: "start" }), 0);
  };

  const shared = { items, setItems, notify };

  return (
    <div className="app">
      <main>
        <Header theme={theme} onToggleTheme={() => setTheme(theme === "dark" ? "light" : "dark")} targetHost={host} onGoto={goto} />
        <Overview items={items} />

        <section className="card" ref={importRef}>
          <div className="section-head">
            <h2>Add findings</h2>
          </div>
          <div className="seg" role="tablist">
            {TABS.map(([id, label]) => (
              <button key={id} type="button" role="tab" aria-selected={tab === id} className={"seg-btn" + (tab === id ? " on" : "")} onClick={() => setTab(id)}>
                {label}
              </button>
            ))}
          </div>
          {tab === "nikto" && <NiktoImport {...shared} host={host} setHost={setHost} />}
          {tab === "manual" && <ManualForm {...shared} />}
          {tab === "library" && <Library {...shared} host={host} setHost={setHost} />}
        </section>

        <section className="card" ref={findingsRef}>
          <Findings {...shared} />
        </section>

        <Method />
      </main>

      {toast && (
        <div className={"toast " + toast.kind} role="status" aria-live="polite">
          <span>{toast.text}</span>
          <button type="button" onClick={() => setToast(null)} aria-label="Dismiss">×</button>
        </div>
      )}
    </div>
  );
}
