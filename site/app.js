const results = document.getElementById("results");
const search = document.getElementById("search");
const category = document.getElementById("category");
let rules = [];

const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));

function render() {
  const q = search.value.trim().toLowerCase();
  const cat = category.value;
  const groups = { mcp: [], agent: [] };
  for (const rule of rules) {
    const family = rule.id.split("/")[0];
    if (cat && family !== cat) continue;
    if (q && !`${rule.id} ${rule.title} ${rule.description} ${rule.reference}`.toLowerCase().includes(q)) continue;
    groups[family]?.push(rule);
  }
  const blocks = [];
  let total = 0;
  for (const [family, list] of Object.entries(groups)) {
    if (!list.length) continue;
    total += list.length;
    const title = family === "mcp" ? "MCP server configuration" : "Agent settings";
    blocks.push(`
      <section class="category-block">
        <div class="category-head"><h3>${title}</h3><span>${list.length} rule(s)</span></div>
        <div class="rule-grid">${list.map((rule) => `
          <article class="rule">
            <div class="rule-top"><span class="sev ${esc(rule.default_severity)}">${esc(rule.default_severity)}</span><span class="rule-id">${esc(rule.id)}</span></div>
            <h4>${esc(rule.title)}</h4>
            <p>${esc(rule.description)}</p>
            <div class="ref">${esc(rule.reference || "")}</div>
          </article>`).join("")}</div>
      </section>`);
  }
  results.innerHTML = total ? blocks.join("") : `<p class="empty">No rules match this search.</p>`;
}

async function boot() {
  try {
    const res = await fetch("rules.json", { cache: "no-cache" });
    rules = await res.json();
    const stat = document.getElementById("stat-rules");
    if (stat) stat.textContent = rules.length;
    search.addEventListener("input", render);
    category.addEventListener("change", render);
    render();
  } catch (err) {
    results.innerHTML = `<p class="empty">Could not load the rule catalog. See <a href="https://github.com/Amirhosseing/agent-preflight/blob/main/docs/rules.md">docs/rules.md</a>.</p>`;
  }
}

boot();
