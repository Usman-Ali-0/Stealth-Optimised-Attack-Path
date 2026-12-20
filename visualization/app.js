/* ============================================================================
   SOPF — Light-Theme Analytics Dashboard Client
   Connects live controls (OpenMP Threads, MPI Ranks, Hybrid Threads/Rank,
   Partition Strategy, Weight Profile, Source/Target, Custom Gen & BloodHound)
   to the C++ engine via visualization/app.py.
   ============================================================================ */

const state = {
  config: null,
  benchmarks: null,
  runData: null,         // Full { command, cli_text, cli_html, result, wall_ms, params }
  result: null,          // Parsed SOPF JSON output
  activeFrontTab: "best",
  activeDonutMode: "mpi",
  selectedPathIdx: "all",
  ompThreads: 4,
  mpiRanks: 2,
  mpiThreads: 2,
  partition: "locality",
  sidebarExpanded: false,
};

// ── Utilities ───────────────────────────────────────────────────────────────

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtNum(n, digits = 0) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return "—";
  return Number(n).toLocaleString(undefined, {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}

function fmtMs(v) {
  if (v === null || v === undefined || Number.isNaN(Number(v))) return "0.000 ms";
  const num = Number(v);
  if (num === 0) return "0.000 ms";
  return num < 10 ? `${num.toFixed(3)} ms` : `${num.toFixed(2)} ms`;
}

function shortLabel(name, limit = 18) {
  const clean = String(name || "").split("@")[0].split(".")[0];
  return clean.length <= limit ? clean : clean.slice(0, limit - 1) + "…";
}

async function apiGet(url) {
  const res = await fetch(url);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function apiPost(url, payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function setStatus(kind, msg) {
  const dot = document.getElementById("engineStatusDot");
  const txt = document.getElementById("engineStatusText");
  dot.className = `status-dot ${kind}`;
  txt.textContent = msg;
}

function showError(msg) {
  const el = document.getElementById("errorBanner");
  if (!msg) {
    el.classList.add("hidden");
    el.textContent = "";
  } else {
    el.textContent = msg;
    el.classList.remove("hidden");
  }
}

// ── Navigation & Pill Helpers ───────────────────────────────────────────────

function switchView(viewId) {
  document.querySelectorAll(".nav-item[data-view], .top-tab[data-view]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewId);
  });
  document.querySelectorAll(".view-section").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `view-${viewId}`);
  });
}

function bindSegmented(groupId, initialVal, inputId, onChange) {
  const grp = document.getElementById(groupId);
  const inp = inputId ? document.getElementById(inputId) : null;
  const setActive = (val) => {
    grp.querySelectorAll(".seg-btn").forEach((b) => {
      b.classList.toggle("active", String(b.dataset.val) === String(val));
    });
    if (inp) inp.value = val;
    onChange(val);
  };
  grp.querySelectorAll(".seg-btn").forEach((b) => {
    b.addEventListener("click", () => setActive(b.dataset.val));
  });
  if (inp) {
    inp.addEventListener("change", () => {
      const n = Math.max(Number(inp.min || 1), Math.min(Number(inp.max || 64), Number(inp.value || 1)));
      setActive(n);
    });
  }
  setActive(initialVal);
}

function updateHybridWorkerBadge() {
  const badge = document.getElementById("hybridWorkerBadge");
  const total = state.mpiRanks * state.mpiThreads;
  badge.textContent = `${total} Total Workers (${state.mpiRanks}R × ${state.mpiThreads}T)`;
}

// ── Dataset Loading ─────────────────────────────────────────────────────────

async function refreshDatasets(selectKey) {
  const cfg = await apiGet("/api/config");
  state.config = cfg;
  const sel = document.getElementById("selDataset");
  sel.innerHTML = "";
  for (const ds of cfg.datasets) {
    const opt = document.createElement("option");
    opt.value = ds.key;
    opt.textContent = ds.label;
    sel.appendChild(opt);
  }
  if (selectKey && cfg.datasets.some((d) => d.key === selectKey)) {
    sel.value = selectKey;
  } else if (cfg.datasets.some((d) => d.key === "large")) {
    sel.value = "large";
  }
  await loadDatasetEndpoints(sel.value);
}

async function loadDatasetEndpoints(datasetKey) {
  const selSrc = document.getElementById("selSource");
  const selTgt = document.getElementById("selTarget");
  selSrc.innerHTML = `<option value="">Loading entry points...</option>`;
  selTgt.innerHTML = `<option value="">Loading targets...</option>`;
  try {
    const info = await apiGet(`/api/dataset-info?dataset=${encodeURIComponent(datasetKey)}`);
    selSrc.innerHTML = "";
    if (info.entry_points && info.entry_points.length) {
      info.entry_points.forEach((ep) => {
        const opt = document.createElement("option");
        opt.value = String(ep.id);
        opt.textContent = `${ep.id} — ${ep.name} (Tier-${ep.tier})`;
        selSrc.appendChild(opt);
      });
    } else {
      selSrc.innerHTML = `<option value="">Auto first entry point</option>`;
    }

    selTgt.innerHTML = "";
    if (info.targets && info.targets.length) {
      info.targets.forEach((tg) => {
        const opt = document.createElement("option");
        opt.value = String(tg.id);
        opt.textContent = `${tg.id} — ${tg.name}`;
        selTgt.appendChild(opt);
      });
    } else {
      selTgt.innerHTML = `<option value="">Domain Admins (Auto)</option>`;
    }
    document.getElementById("inpSourceCustom").value = "";
  } catch (err) {
    selSrc.innerHTML = `<option value="">Auto first entry point</option>`;
    selTgt.innerHTML = `<option value="">Domain Admins (Auto)</option>`;
  }
}

// ── Execute Analysis Against Live C++ Engine ────────────────────────────────

async function runLiveAnalysis() {
  showError("");
  const algos = Array.from(document.querySelectorAll('#algoChecks input[type="checkbox"]:checked')).map(
    (c) => c.value
  );
  if (algos.length === 0) {
    showError("Select at least one algorithm (BFS, Dijkstra, Serial, OpenMP, or MPI+Hybrid).");
    return;
  }

  const dataset = document.getElementById("selDataset").value;
  const customSource = document.getElementById("inpSourceCustom").value.trim();
  const source = customSource || document.getElementById("selSource").value;
  const target = document.getElementById("selTarget").value;
  const weightProfile = document.getElementById("selWeightProfile").value;
  const remediation = document.getElementById("selRemediation").value;
  const pinThreads = document.getElementById("chkPinThreads").checked;
  const showStats = document.getElementById("chkStats").checked;

  const btn = document.getElementById("btnRunAnalysis");
  btn.disabled = true;
  setStatus("running", "Running C++ Engine...");

  try {
    const resp = await apiPost("/api/run", {
      dataset,
      source,
      target,
      algorithms: algos,
      omp_threads: state.ompThreads,
      mpi_ranks: state.mpiRanks,
      mpi_threads: state.mpiThreads,
      partition: state.partition,
      weight_profile: weightProfile,
      remediation,
      pin_threads: pinThreads,
      show_stats: showStats,
    });
    state.runData = resp;
    if (resp.result) {
      state.result = resp.result;
      state.selectedPathIdx = "all";
      renderAllViews();
    }
    if (!resp.ok) {
      showError(`Process exited with code ${resp.exit_code}. Inspect the CLI Output tab for details.`);
      setStatus("error", `Exit code ${resp.exit_code}`);
    } else {
      setStatus("ready", `Completed in ${resp.wall_ms} ms`);
    }
  } catch (err) {
    showError(err.message);
    setStatus("error", "Execution failed");
  } finally {
    btn.disabled = false;
  }
}

// ── Render Orchestrator ─────────────────────────────────────────────────────

function renderAllViews() {
  const r = state.result;
  if (!r) return;

  renderHeaderMeta(r);
  renderKpis(r);
  renderAttackGraph(r);
  renderPerformanceGaugeAndTiming(r);
  renderExecutionBarChart(r);
  renderDonutChart(r);
  renderCliPathCards(r);
  renderParetoTableAndTelemetry(r);
  renderRemediationTables(r);
  renderGraphStats(r);
  renderLiveParetoScatter(r);
  renderCliConsole();
}

function renderHeaderMeta(r) {
  const g = r.graph || {};
  const t = r.timing || {};
  const mpi = r.mpi || {};
  const srcName = g.source?.name || `node ${g.source?.id ?? "?"}`;
  const tgtName = g.target?.name || `node ${g.target?.id ?? "?"}`;
  const modeBits = [];
  if (t.pareto_ms > 0) modeBits.push("Serial");
  if (t.omp_pareto_ms > 0) modeBits.push(`OpenMP ${t.threads || 1}T`);
  if (t.mpi_pareto_ms > 0) {
    modeBits.push(`MPI ${t.ranks || 1}R × ${t.mpi_threads || mpi.omp_threads_per_rank || t.threads || 1}T (${mpi.partition || "hash"})`);
  }
  document.getElementById("activeRunMeta").textContent =
    `Query: ${srcName} → ${tgtName}  |  Weight Profile: ${g.weight_profile || "default"}  |  Modes: ${modeBits.join(" · ") || "Snapshot"}`;
}

function renderKpis(r) {
  const g = r.graph || {};
  const t = r.timing || {};
  const omp = r.openmp || null;
  const mpi = r.mpi || null;
  const val = r.validation || {};
  const front = r.pareto_front || [];

  // 1. Graph Nodes / Edges
  document.getElementById("kpiNodes").textContent = fmtNum(g.nodes || 0);
  document.getElementById("kpiEdgesPill").textContent = `${fmtNum(g.edges || 0)} edges`;
  document.getElementById("kpiLoadSub").textContent =
    t.load_ms ? `Graph load (Rank 0): ${fmtMs(t.load_ms)}` : `Profile: ${g.weight_profile || "default"}`;

  // 2. Severity Reduction (Shortest vs Stealthiest)
  let sh = front.length ? front[0] : r.bfs_path;
  let st = front.length ? front[front.length - 1] : r.dijkstra_path;
  if (front.length) {
    sh = [...front].sort((a, b) => a.hops - b.hops || a.severity - b.severity)[0];
    st = [...front].sort((a, b) => a.severity - b.severity || a.hops - b.hops)[0];
  }
  if (sh && st && sh.severity > 0) {
    const red = 100.0 * (1.0 - st.severity / sh.severity);
    const extra = st.hops - sh.hops;
    document.getElementById("kpiSevRed").textContent = `-${red.toFixed(1)}%`;
    const pill = document.getElementById("kpiExtraHopsPill");
    pill.textContent = `${extra >= 0 ? "+" : ""}${extra} hops`;
    pill.className = `pill-delta ${red > 0 ? "pill-positive" : "pill-neutral"}`;
    document.getElementById("kpiTradeoffSub").textContent =
      `Shortest sev ${sh.severity} (${sh.hops}h) → Stealthiest sev ${st.severity} (${st.hops}h)`;
  } else {
    document.getElementById("kpiSevRed").textContent = "—";
    document.getElementById("kpiExtraHopsPill").textContent = "N/A";
    document.getElementById("kpiTradeoffSub").textContent = "No path reduction computed";
  }

  // 3. Serial Pareto vs BFS
  const parMs = Number(t.pareto_ms || 0);
  const bfsMs = Number(t.bfs_ms || 0);
  document.getElementById("kpiSerialMs").textContent = parMs > 0 ? `${parMs.toFixed(2)} ms` : "Not run";
  const ratioTxt = bfsMs > 0 && parMs > 0 ? `${Math.round(parMs / bfsMs).toLocaleString()}× BFS` : `BFS ${fmtMs(bfsMs)}`;
  document.getElementById("kpiParetoRatioPill").textContent = ratioTxt;
  document.getElementById("kpiFrontSizeSub").textContent = `Pareto front: ${front.length} non-dominated path(s)`;

  // 4. OpenMP Parallel
  const ompMs = Number(t.omp_pareto_ms || 0);
  if (ompMs > 0) {
    const spd = omp?.speedup_vs_serial || (parMs > 0 ? parMs / ompMs : 0);
    const eff = omp?.efficiency_vs_serial ? omp.efficiency_vs_serial * 100 : (spd ? (100 * spd) / Math.max(1, t.threads || 1) : 0);
    document.getElementById("kpiOmpSpeedup").textContent = spd > 0 ? `${spd.toFixed(2)}×` : `${ompMs.toFixed(2)} ms`;
    const ompMatch = val.serial_omp_match ?? omp?.correct_vs_serial ?? true;
    const mpill = document.getElementById("kpiOmpMatchPill");
    mpill.textContent = ompMatch ? "MATCH ✓" : "MISMATCH ✗";
    mpill.className = `pill-delta ${ompMatch ? "pill-positive" : "pill-negative"}`;
    document.getElementById("kpiOmpSub").textContent =
      `${ompMs.toFixed(2)} ms · ${t.threads || 1}T · ${eff.toFixed(1)}% eff`;
  } else {
    document.getElementById("kpiOmpSpeedup").textContent = "Skipped";
    document.getElementById("kpiOmpMatchPill").textContent = "—";
    document.getElementById("kpiOmpSub").textContent = "Enable OpenMP in controls above";
  }

  // 5. MPI + Hybrid
  const mpiMs = Number(t.mpi_pareto_ms || 0);
  if (mpiMs > 0 && mpi) {
    const spd = mpi.speedup_vs_serial || (parMs > 0 ? parMs / mpiMs : 0);
    const mpiOk = val.serial_mpi_match ?? mpi.correct_vs_serial ?? true;
    document.getElementById("kpiMpiSpeedup").textContent = spd > 0 ? `${spd.toFixed(2)}×` : `${mpiMs.toFixed(2)} ms`;
    const cp = document.getElementById("kpiMpiCutPill");
    cp.textContent = `${(Number(mpi.cross_edge_ratio || 0) * 100).toFixed(1)}% cuts`;
    cp.className = `pill-delta ${mpiOk ? "pill-indigo" : "pill-negative"}`;
    document.getElementById("kpiMpiSub").textContent =
      `${mpiMs.toFixed(2)} ms · ${mpi.ranks}R×${mpi.omp_threads_per_rank}T (${mpi.partition}) · ${mpiOk ? "MATCH ✓" : "ERR"}`;
  } else {
    document.getElementById("kpiMpiSpeedup").textContent = "Skipped";
    document.getElementById("kpiMpiCutPill").textContent = "—";
    document.getElementById("kpiMpiSub").textContent = "Enable MPI+Hybrid in controls above";
  }
}

// ── Layered Light-Theme Attack-Path SVG Graph ───────────────────────────────

function renderAttackGraph(r) {
  const container = document.getElementById("attackGraphContainer");
  const chipsDiv = document.getElementById("pathIsolateChips");
  const front = r.pareto_front || [];
  let paths = front.length ? [...front] : [];
  if (!paths.length) {
    if (r.bfs_path?.nodes?.length) paths.push(r.bfs_path);
    if (r.dijkstra_path?.nodes?.length) paths.push(r.dijkstra_path);
  }

  // Deduplicate identical node sequences while keeping exact index
  const seen = new Set();
  const uniq = [];
  paths.forEach((p) => {
    const seq = (p.nodes || []).join("|");
    if (!seq || seen.has(seq)) return;
    seen.add(seq);
    uniq.push({ ...p, _idx: uniq.length });
  });

  chipsDiv.innerHTML = `<button type="button" class="chip ${state.selectedPathIdx === "all" ? "active" : ""}" data-pidx="all">All (${uniq.length})</button>`;

  if (!uniq.length) {
    container.innerHTML = `<div class="muted-note">No attack paths found between selected Source and Target.</div>`;
    return;
  }

  const minH = Math.min(...uniq.map((p) => p.hops));
  const minS = Math.min(...uniq.map((p) => p.severity));
  uniq.forEach((p) => {
    if (p.hops === minH && p.severity === minS) {
      p._role = "Shortest & Stealthiest";
      p._color = "#1f9d6b";
    } else if (p.hops === minH) {
      p._role = "Shortest";
      p._color = "#d9534f";
    } else if (p.severity === minS) {
      p._role = "Stealthiest";
      p._color = "#1f9d6b";
    } else {
      p._role = "Trade-off";
      p._color = "#6882f5";
    }
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = `chip ${state.selectedPathIdx === p._idx ? "active" : ""}`;
    chip.dataset.pidx = String(p._idx);
    chip.textContent = `#${p._idx + 1} ${p._role} (${p.hops}h, sev ${p.severity})`;
    chipsDiv.appendChild(chip);
  });

  chipsDiv.querySelectorAll(".chip").forEach((c) => {
    c.addEventListener("click", () => {
      state.selectedPathIdx = c.dataset.pidx === "all" ? "all" : Number(c.dataset.pidx);
      applyPathIsolation();
    });
  });

  const srcName = r.graph?.source?.name || uniq[0].nodes[0];
  const tgtName = r.graph?.target?.name || uniq[0].nodes[uniq[0].nodes.length - 1];
  document.getElementById("graphSubtitle").textContent =
    `${srcName} → ${tgtName} (${uniq.length} unique route topology across Pareto frontier)`;

  const parValid = r.validation?.pareto_validated ?? true;
  const valBadge = document.getElementById("paretoValidationBadge");
  valBadge.textContent = parValid ? "✓ Front Validated (No Dominated)" : "✗ Dominated Solution Found";
  valBadge.style.color = parValid ? "#15803d" : "#b91c1c";

  // Build layered layout
  const nodeMeta = new Map();
  const maxHop = Math.max(...uniq.map((p) => p.nodes.length - 1));
  uniq.forEach((p) => {
    const names = p.nodes || [];
    const tiers = p.node_tiers || [];
    const types = p.node_types || [];
    names.forEach((nm, idx) => {
      const col = idx === names.length - 1 ? maxHop : idx;
      if (!nodeMeta.has(nm)) {
        nodeMeta.set(nm, {
          name: nm,
          tier: tiers[idx] || "Tier-2",
          type: types[idx] || "Unknown",
          col,
          pathIndices: new Set(),
        });
      } else {
        const entry = nodeMeta.get(nm);
        entry.col = idx === names.length - 1 ? maxHop : Math.min(entry.col, col);
      }
      nodeMeta.get(nm).pathIndices.add(p._idx);
    });
  });

  const colBuckets = new Map();
  nodeMeta.forEach((nm) => {
    if (!colBuckets.has(nm.col)) colBuckets.set(nm.col, []);
    colBuckets.get(nm.col).push(nm);
  });
  colBuckets.forEach((arr) => {
    arr.sort((a, b) => Math.min(...a.pathIndices) - Math.min(...b.pathIndices) || a.name.localeCompare(b.name));
  });

  const maxRows = Math.max(...Array.from(colBuckets.values()).map((a) => a.length));
  const colGap = 248;
  const rowGap = 92;
  const marginX = 96;
  const W = Math.max(920, marginX * 2 + maxHop * colGap);
  const H = Math.max(310, maxRows * rowGap + 84);

  colBuckets.forEach((arr, col) => {
    const startY = (H - (arr.length - 1) * rowGap) / 2;
    arr.forEach((nm, rIdx) => {
      nm.x = marginX + col * colGap;
      nm.y = startY + rIdx * rowGap;
    });
  });

  const edgeMap = new Map();
  uniq.forEach((p) => {
    const names = p.nodes || [];
    const etypes = p.edge_types || [];
    const esevs = p.edge_severities || [];
    const ttps = p.attack_techniques || [];
    for (let i = 0; i < names.length - 1; i++) {
      const u = names[i];
      const v = names[i + 1];
      const et = etypes[i] || "Edge";
      const sev = esevs[i] ?? 1;
      const ttp = ttps[i] || "";
      const key = `${u}->${v}::${et}`;
      if (!edgeMap.has(key)) {
        edgeMap.set(key, { src: u, dst: v, edge_type: et, sev, ttp, pathIndices: new Set(), roles: [] });
      }
      edgeMap.get(key).pathIndices.add(p._idx);
      edgeMap.get(key).roles.push(p._role);
    }
  });

  const tierStyle = {
    "Tier-0": { fill: "#fef2f2", stroke: "#d9534f", text: "#991b1b" },
    "Tier-1": { fill: "#fffbeb", stroke: "#d97706", text: "#92400e" },
    "Tier-2": { fill: "#ecfdf3", stroke: "#1f9d6b", text: "#166534" },
  };

  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px;height:auto;font-family:Inter,sans-serif;">
    <defs>
      <marker id="mk-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#d9534f"/></marker>
      <marker id="mk-ind" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#6882f5"/></marker>
      <marker id="mk-sag" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#1f9d6b"/></marker>
    </defs>`;

  let eIdx = 0;
  edgeMap.forEach((e) => {
    const u = nodeMeta.get(e.src);
    const v = nodeMeta.get(e.dst);
    let col = "#6882f5";
    let mk = "mk-ind";
    let dash = "";
    if (e.roles.some((x) => x.includes("Stealthiest"))) {
      col = "#1f9d6b";
      mk = "mk-sag";
    } else if (e.roles.some((x) => x.includes("Shortest"))) {
      col = "#d9534f";
      mk = "mk-red";
      dash = 'stroke-dasharray="6,4"';
    }
    const x1 = u.x + 64;
    const y1 = u.y;
    const x2 = v.x - 68;
    const y2 = v.y;
    const dx = Math.max(42, (x2 - x1) * 0.44);
    const curveOff = Math.abs(y2 - y1) < 12 ? ((eIdx % 2 === 0 ? -1 : 1) * 14) : 0;
    const pAttr = Array.from(e.pathIndices).join(" ");
    const mx = (x1 + x2) / 2;
    const my = (y1 + y2) / 2 + (curveOff !== 0 ? curveOff : -10);
    const label = `${e.edge_type} [${e.sev}]${e.ttp ? " " + e.ttp : ""}`;
    const pillW = Math.min(Math.max(76, label.length * 5.6 + 12), Math.max(108, x2 - x1 - 14));

    svg += `<g class="graph-edge" data-paths="${pAttr}" data-info="${esc(e.src)} ─[${esc(e.edge_type)} sev:${e.sev}${e.ttp ? " " + esc(e.ttp) : ""}]─> ${esc(e.dst)}">
      <path d="M ${x1} ${y1} C ${x1 + dx} ${y1 + curveOff}, ${x2 - dx} ${y2 + curveOff}, ${x2} ${y2}"
            fill="none" stroke="${col}" stroke-width="2.4" ${dash} marker-end="url(#${mk})"/>
      <rect x="${mx - pillW / 2}" y="${my - 11}" width="${pillW}" height="17" rx="4" fill="#ffffff" stroke="${col}" stroke-width="1"/>
      <text x="${mx}" y="${my + 1}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#1f2937">${esc(label)}</text>
    </g>`;
    eIdx++;
  });

  nodeMeta.forEach((n) => {
    const stStyle = tierStyle[n.tier] || { fill: "#f9fafb", stroke: "#9ca3af", text: "#1f2937" };
    const pAttr = Array.from(n.pathIndices).join(" ");
    svg += `<g class="graph-node" data-paths="${pAttr}" data-info="Node: ${esc(n.name)} (${esc(n.type)} · ${esc(n.tier)})">
      <rect x="${n.x - 62}" y="${n.y - 22}" width="124" height="44" rx="9" fill="${stStyle.fill}" stroke="${stStyle.stroke}" stroke-width="1.8"/>
      <text x="${n.x}" y="${n.y - 2}" text-anchor="middle" font-size="11" font-weight="700" fill="${stStyle.text}">${esc(shortLabel(n.name, 16))}</text>
      <text x="${n.x}" y="${n.y + 14}" text-anchor="middle" font-size="9.5" fill="#6b7280">${esc(n.type)} · ${esc(n.tier)}</text>
    </g>`;
  });

  svg += `</svg>`;
  container.innerHTML = svg;

  container.querySelectorAll(".graph-node, .graph-edge").forEach((el) => {
    el.addEventListener("mouseenter", () => {
      document.getElementById("graphInspector").textContent = el.dataset.info;
    });
  });

  applyPathIsolation();
}

function applyPathIsolation() {
  const idx = state.selectedPathIdx;
  document.querySelectorAll("#pathIsolateChips .chip").forEach((c) => {
    c.classList.toggle("active", String(idx) === c.dataset.pidx);
  });
  document.querySelectorAll("#attackGraphContainer .graph-node, #attackGraphContainer .graph-edge").forEach((el) => {
    if (idx === "all") {
      el.classList.remove("dimmed");
    } else {
      const list = (el.dataset.paths || "").split(" ").map(Number);
      el.classList.toggle("dimmed", !list.includes(Number(idx)));
    }
  });
  document.querySelectorAll("#paretoTableBody tr.clickable-row").forEach((row) => {
    row.classList.toggle("selected", String(idx) === row.dataset.pidx);
  });
}

// ── Performance Semi-Circle Gauge & Exact CLI Timing Summary List ───────────

function renderPerformanceGaugeAndTiming(r) {
  const t = r.timing || {};
  const omp = r.openmp || {};
  const mpi = r.mpi || {};

  const parMs = Number(t.pareto_ms || 0);
  const ompMs = Number(t.omp_pareto_ms || 0);
  const mpiMs = Number(t.mpi_pareto_ms || 0);
  const ompSpd = Number(omp.speedup_vs_serial || (parMs > 0 && ompMs > 0 ? parMs / ompMs : 0));
  const mpiSpd = Number(mpi.speedup_vs_serial || (parMs > 0 && mpiMs > 0 ? parMs / mpiMs : 0));
  const bestSpd = Math.max(ompSpd, mpiSpd, 1.0);
  const effPct = ompSpd >= mpiSpd && omp.efficiency_vs_serial
    ? Math.min(100, omp.efficiency_vs_serial * 100)
    : (mpi.efficiency_vs_serial ? Math.min(100, mpi.efficiency_vs_serial * 100) : 0);

  // Clean pastel segmented semi-circle gauge inspired by template video
  const gaugeSvg = `
    <svg viewBox="0 0 240 132" width="230" height="126" aria-label="Speedup and Efficiency Gauge">
      <path d="M 32 112 A 88 88 0 0 1 208 112" fill="none" stroke="#eaecf0" stroke-width="18" stroke-linecap="round"/>
      <path d="M 32 112 A 88 88 0 0 1 82 32" fill="none" stroke="#b5ec6a" stroke-width="18" stroke-linecap="round"/>
      <path d="M 90 28 A 88 88 0 0 1 168 38" fill="none" stroke="#6882f5" stroke-width="18" stroke-linecap="round"/>
      <path d="M 176 44 A 88 88 0 0 1 208 112" fill="none" stroke="#fbe3a4" stroke-width="18" stroke-linecap="round" opacity="${effPct >= 60 ? 1 : 0.45}"/>
      <text x="120" y="92" text-anchor="middle" font-size="26" font-weight="700" fill="#111827">${bestSpd.toFixed(2)}×</text>
      <text x="120" y="112" text-anchor="middle" font-size="11.5" font-weight="500" fill="#6b7280">Peak Speedup (${effPct.toFixed(0)}% eff)</text>
    </svg>`;
  document.getElementById("speedupGaugeContainer").innerHTML = gaugeSvg;

  // Exact CLI Timing Summary items
  const rows = [];
  if (t.load_ms) rows.push(["Graph load (rank 0)", fmtMs(t.load_ms), "#94a3b8"]);
  if (t.bfs_ms) rows.push(["BFS shortest path", fmtMs(t.bfs_ms), "#6882f5"]);
  if (t.dijkstra_ms) rows.push(["Dijkstra min-severity", fmtMs(t.dijkstra_ms), "#1f9d6b"]);
  if (t.pareto_ms) rows.push(["Pareto (serial)", fmtMs(t.pareto_ms), "#6b7280"]);
  if (t.omp_pareto_ms) rows.push([`Pareto (OpenMP/${t.threads || 1})`, fmtMs(t.omp_pareto_ms), "#6882f5"]);
  if (t.mpi_pareto_ms) {
    rows.push([`Pareto (MPI ${t.ranks || 1}×${t.mpi_threads || t.threads || 1})`, fmtMs(t.mpi_pareto_ms), "#d97706"]);
  }
  if (r.remediation_meta?.eval_ms) {
    rows.push([`Remediation (${r.remediation_meta.mode})`, fmtMs(r.remediation_meta.eval_ms), "#1f9d6b"]);
  }
  if (t.max_rank_peak_rss_kb) {
    rows.push(["Max rank peak RSS", `${fmtNum(t.max_rank_peak_rss_kb)} KB`, "#94a3b8"]);
  }
  if (t.sum_ranks_peak_rss_kb && (t.ranks || 1) > 1) {
    rows.push([`Sum ranks peak RSS (${t.ranks}R)`, `${fmtNum(t.sum_ranks_peak_rss_kb)} KB`, "#94a3b8"]);
  }

  document.getElementById("cliTimingSummaryList").innerHTML = rows
    .map(
      ([k, v, c]) =>
        `<div class="timing-row"><span class="t-key"><i class="t-dot" style="background:${c}"></i>${esc(k)}</span><span class="t-val">${esc(v)}</span></div>`
    )
    .join("");
}

// ── Rounded Pill-Bar Execution & Stage Breakdown Chart (Template Style) ───────

function renderExecutionBarChart(r) {
  const t = r.timing || {};
  const omp = r.openmp || {};
  const mpi = r.mpi || {};

  document.getElementById("stageSummaryStrip").innerHTML = `
    <div class="mini-box"><span class="mini-box-lbl">Serial Pareto</span><span class="mini-box-val">${fmtMs(t.pareto_ms)}</span></div>
    <div class="mini-box"><span class="mini-box-lbl">OpenMP Expand / Merge</span><span class="mini-box-val">${omp.expand_ms ? Number(omp.expand_ms).toFixed(1) + " / " + Number(omp.merge_ms || 0).toFixed(1) + " ms" : "—"}</span></div>
    <div class="mini-box"><span class="mini-box-lbl">MPI Comp / Comm</span><span class="mini-box-val">${mpi.compute_ms ? Number(mpi.compute_ms).toFixed(1) + " / " + Number(mpi.comm_ms || 0).toFixed(1) + " ms" : "—"}</span></div>`;

  const bars = [];
  if (t.bfs_ms > 0) bars.push({ label: "BFS", segs: [{ v: t.bfs_ms, c: "#94a3b8" }], total: t.bfs_ms });
  if (t.dijkstra_ms > 0) bars.push({ label: "Dijkstra", segs: [{ v: t.dijkstra_ms, c: "#cbd5e1" }], total: t.dijkstra_ms });
  if (t.pareto_ms > 0) bars.push({ label: "Serial Pareto", segs: [{ v: t.pareto_ms, c: "#94a3b8" }], total: t.pareto_ms });
  if (t.omp_pareto_ms > 0) {
    const exp = Number(omp.expand_ms || t.omp_pareto_ms);
    const mrg = Number(omp.merge_ms || 0);
    const other = Math.max(0, t.omp_pareto_ms - exp - mrg);
    bars.push({
      label: `OpenMP (${t.threads || 1}T)`,
      segs: [{ v: exp + other, c: "#6882f5" }, { v: mrg, c: "#b5ec6a" }],
      total: t.omp_pareto_ms,
    });
  }
  if (t.mpi_pareto_ms > 0) {
    const comp = Number(mpi.compute_ms || t.mpi_pareto_ms);
    const comm = Number(mpi.comm_ms || 0);
    const sc = Number(mpi.scatter_ms || 0);
    bars.push({
      label: `MPI (${t.ranks || 1}×${t.mpi_threads || 1})`,
      segs: [{ v: comp, c: "#6882f5" }, { v: comm, c: "#b5ec6a" }],
      extraLabel: sc > 0 ? `+scatter ${sc.toFixed(0)}ms` : "",
      total: Math.max(t.mpi_pareto_ms, comp + comm),
    });
  }

  const div = document.getElementById("timingBarChart");
  if (!bars.length) {
    div.innerHTML = `<div class="muted-note">No execution timings in current result.</div>`;
    return;
  }

  const maxV = Math.max(...bars.map((b) => b.total), 1);
  const W = 620, H = 225, px = 54, py = 20, pw = 540, ph = 160;
  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="height:auto;font-family:Inter,sans-serif;">`;
  for (let i = 0; i <= 4; i++) {
    const y = py + ph - (i / 4) * ph;
    const val = (maxV * i) / 4;
    svg += `<line x1="${px}" y1="${y}" x2="${px + pw}" y2="${y}" stroke="#eaecf0" stroke-width="1"/>`;
    svg += `<text x="${px - 8}" y="${y + 4}" text-anchor="end" font-size="10" fill="#9ca3af">${val < 1 ? val.toFixed(2) : Math.round(val)} ms</text>`;
  }

  const slot = pw / bars.length;
  bars.forEach((b, idx) => {
    const bw = Math.min(44, slot * 0.45);
    const bx = px + idx * slot + (slot - bw) / 2;
    let curY = py + ph;
    b.segs.forEach((s, si) => {
      const sh = Math.max(s.v > 0 ? 3 : 0, (s.v / maxV) * ph);
      const rx = si === b.segs.length - 1 ? 6 : 2;
      svg += `<rect x="${bx}" y="${curY - sh}" width="${bw}" height="${sh}" rx="${rx}" fill="${s.c}"/>`;
      curY -= sh;
    });
    const lblTop = b.total < 1 ? `${b.total.toFixed(3)}` : `${b.total.toFixed(1)}`;
    svg += `<text x="${bx + bw / 2}" y="${curY - 6}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#111827">${lblTop} ms</text>`;
    svg += `<text x="${bx + bw / 2}" y="${py + ph + 18}" text-anchor="middle" font-size="11" font-weight="500" fill="#374151">${esc(b.label)}</text>`;
    if (b.extraLabel) {
      svg += `<text x="${bx + bw / 2}" y="${py + ph + 32}" text-anchor="middle" font-size="9.5" fill="#9ca3af">${esc(b.extraLabel)}</text>`;
    }
  });

  svg += `</svg>`;
  div.innerHTML = svg;
}

// ── Clean Donut Distribution Widget (MPI Cuts / Node Tiers / Edge Types) ────

function renderDonutChart(r) {
  const container = document.getElementById("donutContainer");
  const sub = document.getElementById("donutSubtitle");
  const mode = state.activeDonutMode;

  let slices = [];
  if (mode === "mpi" && r.mpi && r.mpi.global_edges) {
    const cross = Number(r.mpi.cross_partition_edges || 0);
    const local = Math.max(0, Number(r.mpi.global_edges) - cross);
    sub.textContent = `Boundary cuts across ${r.mpi.ranks} ranks (${r.mpi.partition})`;
    slices = [
      { name: "Local Intra-Rank", val: local, color: "#6882f5" },
      { name: "Cross-Partition Cut", val: cross, color: "#fbe3a4" },
    ];
  } else if (mode === "tiers" && r.graph_stats) {
    const gs = r.graph_stats;
    sub.textContent = `AD tier distribution across ${fmtNum(r.graph.nodes)} nodes`;
    slices = [
      { name: "Tier-0 (Admins/DCs)", val: gs.tier0_count || 0, color: "#d9534f" },
      { name: "Tier-1 (Servers)", val: gs.tier1_count || 0, color: "#fbe3a4" },
      { name: "Tier-2 (Users/Wks)", val: gs.tier2_count || 0, color: "#b5ec6a" },
    ];
  } else if (r.graph_stats?.edge_types) {
    sub.textContent = `Top edge relationship types`;
    const colors = ["#6882f5", "#b5ec6a", "#fbe3a4", "#94a3b8", "#f3a683", "#cbd5e1"];
    const entries = Object.entries(r.graph_stats.edge_types).sort((a, b) => b[1] - a[1]);
    const top5 = entries.slice(0, 5);
    const rest = entries.slice(5).reduce((acc, e) => acc + e[1], 0);
    slices = top5.map(([name, val], i) => ({ name, val, color: colors[i] }));
    if (rest > 0) slices.push({ name: "Other Types", val: rest, color: colors[5] });
  } else if (r.mpi?.global_edges) {
    const cross = Number(r.mpi.cross_partition_edges || 0);
    const local = Math.max(0, Number(r.mpi.global_edges) - cross);
    sub.textContent = `Boundary cuts across ${r.mpi.ranks} ranks`;
    slices = [
      { name: "Local Intra-Rank", val: local, color: "#6882f5" },
      { name: "Cross-Partition Cut", val: cross, color: "#fbe3a4" },
    ];
  } else {
    sub.textContent = "Enable --stats or MPI+Hybrid to populate breakdown";
    container.innerHTML = `<div class="muted-note">Run with <strong>Collect Graph Stats (--stats)</strong> or <strong>MPI+Hybrid</strong> checked.</div>`;
    return;
  }

  const total = slices.reduce((s, x) => s + x.val, 0) || 1;
  const cx = 92, cy = 92, radius = 64, circ = 2 * Math.PI * radius;
  let offset = 0;
  let rings = "";
  slices.forEach((s) => {
    const frac = s.val / total;
    const len = frac * circ;
    rings += `<circle cx="${cx}" cy="${cy}" r="${radius}" fill="none" stroke="${s.color}" stroke-width="26"
      stroke-dasharray="${len} ${circ - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${cx} ${cy})"/>`;
    offset += len;
  });

  const svg = `<svg width="184" height="184" viewBox="0 0 184 184">
    <circle cx="${cx}" cy="${cy}" r="${radius}" fill="none" stroke="#f2f4f7" stroke-width="26"/>
    ${rings}
    <text x="${cx}" y="${cy - 2}" text-anchor="middle" font-size="11" fill="#6b7280">Total</text>
    <text x="${cx}" y="${cy + 16}" text-anchor="middle" font-size="15" font-weight="700" fill="#111827">${fmtNum(total)}</text>
  </svg>`;

  const legend = slices
    .map(
      (s) => `<div class="donut-leg-row">
        <span class="donut-leg-name"><i class="lg-dot" style="background:${s.color}"></i>${esc(s.name)}</span>
        <span class="donut-leg-num">${((100 * s.val) / total).toFixed(1)}% <span style="color:#9ca3af;font-weight:400;">(${fmtNum(s.val)})</span></span>
      </div>`
    )
    .join("");

  container.innerHTML = `${svg}<div class="donut-legend">${legend}</div>`;
}

// ── Exact CLI Route Cards (BFS, Dijkstra, Pareto Shortest, Pareto Stealthiest)

function makePathCard(title, pathObj, variantClass) {
  if (!pathObj || !pathObj.nodes || !pathObj.nodes.length) {
    return `<article class="path-card ${variantClass}">
      <div class="path-card-head"><span class="path-card-title">${esc(title)}</span></div>
      <div class="muted-note">No path returned / algorithm disabled.</div>
    </article>`;
  }

  let chainHtml = "";
  const nodes = pathObj.nodes || [];
  const tiers = pathObj.node_tiers || [];
  const etypes = pathObj.edge_types || [];
  const sevs = pathObj.edge_severities || [];

  nodes.forEach((n, i) => {
    const t = tiers[i] || "";
    const tcls = t === "Tier-0" ? "t0" : t === "Tier-1" ? "t1" : t === "Tier-2" ? "t2" : "";
    chainHtml += `<span class="p-node ${tcls}">${esc(n)}</span>`;
    if (i + 1 < nodes.length && i < etypes.length) {
      chainHtml += `<span class="p-edge">&rarr; ${esc(etypes[i])} sev:${sevs[i] ?? "?"} &rarr;</span>`;
    }
  });

  const ttps = Array.from(new Set((pathObj.attack_techniques || []).filter(Boolean)));
  const ttpHtml = ttps.length
    ? ttps.map((id) => `<span class="ttp-pill">${esc(id)}</span>`).join("")
    : `<span class="muted-note">None (Structural membership edges only)</span>`;

  return `<article class="path-card ${variantClass}">
    <div class="path-card-head">
      <span class="path-card-title">${esc(title)}</span>
      <div class="path-metrics">
        <span>Hops: <strong>${pathObj.hops}</strong></span>
        <span>Severity: <strong>${pathObj.severity}</strong></span>
        <span>Coverage: <strong>${pathObj.coverage}</strong></span>
        <span>Risk: <strong>${Number(pathObj.risk || 0).toFixed(2)}</strong></span>
      </div>
    </div>
    <div class="path-chain">${chainHtml}</div>
    <div class="ttp-row"><strong>ATT&amp;CK:</strong> ${ttpHtml}</div>
  </article>`;
}

function renderCliPathCards(r) {
  const front = r.pareto_front || [];
  const pShort = front.length ? front[0] : null;
  const pStealth = front.length > 1 ? front[front.length - 1] : pShort;

  document.getElementById("cliPathCardsGrid").innerHTML = [
    makePathCard("BFS Shortest Path (Min Hops Baseline)", r.bfs_path, "shortest"),
    makePathCard("Dijkstra Min-Severity Path (Structural Cost Baseline)", r.dijkstra_path, "stealthiest"),
    makePathCard("Pareto Shortest (Min Hops on Front)", pShort, "shortest"),
    makePathCard("Pareto Stealthiest (Min Severity on Front)", pStealth, "stealthiest"),
  ].join("");
}

// ── Pareto Front Tables & Exact OpenMP/MPI Distributed Telemetry ────────────

function renderParetoTableAndTelemetry(r) {
  const frontMap = {
    best: r.serial_pareto_front?.length ? r.serial_pareto_front : (r.pareto_front || []),
    omp: r.omp_pareto_front || [],
    mpi: r.mpi_pareto_front || [],
  };
  let rows = frontMap[state.activeFrontTab] || [];
  if (!rows.length && r.pareto_front?.length) rows = r.pareto_front;

  const val = r.validation || {};
  const banner = document.getElementById("paretoMatchBanner");
  const tags = [];
  if (r.timing?.pareto_ms > 0) tags.push(`Serial (${(r.serial_pareto_front || r.pareto_front || []).length} paths)`);
  if (r.openmp) tags.push(`OpenMP: ${val.serial_omp_match ?? r.openmp.correct_vs_serial ? "MATCH ✓" : "MISMATCH ✗"}`);
  if (r.mpi) tags.push(`MPI: ${val.serial_mpi_match ?? r.mpi.correct_vs_serial ? "MATCH ✓" : "MISMATCH ✗"}`);
  banner.textContent = tags.join("  ·  ") || "Pareto optimal non-dominated route set";

  const tbody = document.getElementById("paretoTableBody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted-note">No paths for selected front.</td></tr>`;
  } else {
    // Map node sequences back to unique topology indices for click-isolation
    const seqMap = new Map();
    const baseFront = r.pareto_front || [];
    let uCount = 0;
    baseFront.forEach((p) => {
      const k = (p.nodes || []).join("|");
      if (!seqMap.has(k)) seqMap.set(k, uCount++);
    });

    tbody.innerHTML = rows
      .map((p, idx) => {
        const uIdx = seqMap.get((p.nodes || []).join("|")) ?? idx;
        const ttps = Array.from(new Set((p.attack_techniques || []).filter(Boolean))).join(", ") || "None";
        const riskCls = p.risk >= 3.0 ? "pill-negative" : p.risk >= 2.0 ? "pill-amber" : "pill-positive";
        const chain = (p.nodes || []).map((n) => shortLabel(n, 14)).join(" → ");
        return `<tr class="clickable-row ${String(state.selectedPathIdx) === String(uIdx) ? "selected" : ""}" data-pidx="${uIdx}">
          <td><strong>#${idx + 1}</strong></td>
          <td>${p.hops}</td>
          <td><strong>${p.severity}</strong></td>
          <td>${p.coverage}</td>
          <td><span class="pill-delta ${riskCls}">${Number(p.risk || 0).toFixed(2)}</span></td>
          <td><code>${esc(ttps)}</code></td>
          <td style="font-size:11.5px;color:#4b5563;">${esc(chain)}</td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr.clickable-row").forEach((tr) => {
      tr.addEventListener("click", () => {
        const clicked = Number(tr.dataset.pidx);
        state.selectedPathIdx = state.selectedPathIdx === clicked ? "all" : clicked;
        applyPathIsolation();
      });
    });
  }

  // Exact CLI OpenMP + MPI Telemetry Grid
  const tel = [];
  if (r.openmp) {
    const o = r.openmp;
    tel.push(["OMP Speedup", `${Number(o.speedup_vs_serial || 0).toFixed(2)}× (${(Number(o.efficiency_vs_serial || 0) * 100).toFixed(1)}%)`]);
    tel.push(["OMP Expand / Merge", `${Number(o.expand_ms || 0).toFixed(2)} / ${Number(o.merge_ms || 0).toFixed(2)} ms`]);
    tel.push(["OMP Labels (Pruned)", `${fmtNum(o.labels_processed || 0)} (${fmtNum(o.labels_pruned || 0)})`]);
  }
  if (r.mpi) {
    const m = r.mpi;
    const totMs = Number(r.timing?.mpi_pareto_ms || 1);
    tel.push(["MPI Config", `${m.partition} (${m.ranks}R × ${m.omp_threads_per_rank}T)`]);
    tel.push(["Cross-Part Edges", `${fmtNum(m.cross_partition_edges)} / ${fmtNum(m.global_edges)} (${(Number(m.cross_edge_ratio || 0) * 100).toFixed(2)}%)`]);
    tel.push(["Load Imbalance", `deg ${Number(m.degree_load_imbalance || 1).toFixed(3)} | lbl ${Number(m.label_load_imbalance || 1).toFixed(3)}`]);
    tel.push(["Scatter / Reconstruct", `${Number(m.scatter_ms || 0).toFixed(2)} / ${Number(m.reconstruct_ms || 0).toFixed(3)} ms`]);
    tel.push(["MPI Compute / Comm", `${Number(m.compute_ms || 0).toFixed(2)} ms (${((100 * m.compute_ms) / totMs).toFixed(1)}%) / ${Number(m.comm_ms || 0).toFixed(2)} ms`]);
    tel.push(["Boundary Traffic", `${fmtNum(m.boundary_labels_sent || 0)} lbls (${(Number(m.boundary_bytes_sent || 0) / 1024).toFixed(1)} KB)`]);
  }
  if (r.remediation_meta?.eval_remediate) {
    const rm = r.remediation_meta;
    tel.push(["Remediation Eval", `${rm.mode} (${Number(rm.eval_ms || 0).toFixed(2)} ms)`]);
    if (rm.load_imbalance) {
      tel.push(["Rem. Imbalance", `${Number(rm.load_imbalance).toFixed(3)} (max ${Number(rm.max_rank_ms || 0).toFixed(1)} ms)`]);
    }
  }

  const telDiv = document.getElementById("parallelTelemetryBox");
  if (!tel.length) {
    telDiv.style.display = "none";
  } else {
    telDiv.style.display = "grid";
    telDiv.innerHTML = tel.map(([k, v]) => `<div class="tel-item"><span class="tel-k">${esc(k)}</span><span class="tel-v">${esc(v)}</span></div>`).join("");
  }
}

// ── Remediation Tables & Filter ─────────────────────────────────────────────

function renderRemediationTables(r) {
  const rems = r.remediations || [];
  const rm = r.remediation_meta;
  const metaTxt = rm
    ? `Mode: ${rm.mode} · ${fmtMs(rm.eval_ms)}${rm.load_imbalance ? ` · imbalance ${Number(rm.load_imbalance).toFixed(3)}` : ""}`
    : `${rems.length} prioritized edge removals`;
  document.getElementById("remediationMetaText").textContent = metaTxt;
  document.getElementById("remFullMeta").textContent = `${rems.length} candidates — ${metaTxt}`;

  document.getElementById("remediationMiniBody").innerHTML = rems.slice(0, 8).length
    ? rems
        .slice(0, 8)
        .map(
          (x, i) => `<tr>
            <td><strong>#${i + 1}</strong></td>
            <td style="font-size:12px;"><code>${esc(x.edge)}</code></td>
            <td><span class="pill-delta pill-neutral">${esc(x.type)}</span></td>
            <td>${Number(x.exposure || 0).toFixed(1)}</td>
            <td><span class="pill-delta ${i < 3 ? "pill-negative" : "pill-amber"}">${Number(x.priority || 0).toFixed(2)}</span></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted-note">No remediations generated.</td></tr>`;

  filterFullRemediations();
}

function filterFullRemediations() {
  const rems = state.result?.remediations || [];
  const q = (document.getElementById("remSearchInput").value || "").toLowerCase().trim();
  const filtered = rems
    .map((r, idx) => ({ ...r, rank: idx + 1 }))
    .filter((r) => !q || r.edge.toLowerCase().includes(q) || r.type.toLowerCase().includes(q));

  document.getElementById("remediationFullBody").innerHTML = filtered.length
    ? filtered
        .map(
          (x) => `<tr>
            <td><strong>#${x.rank}</strong></td>
            <td><code>${esc(x.edge)}</code></td>
            <td><span class="pill-delta pill-neutral">${esc(x.type)}</span></td>
            <td>${Number(x.exposure || 0).toFixed(1)}</td>
            <td>${Number(x.cost || 1).toFixed(1)}</td>
            <td><span class="pill-delta ${x.rank <= 3 ? "pill-negative" : "pill-indigo"}">${Number(x.priority || 0).toFixed(2)}</span></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="muted-note">No matching remediation edges.</td></tr>`;
}

// ── Graph Statistics View (--stats) ─────────────────────────────────────────

function renderGraphStats(r) {
  const box = document.getElementById("graphStatsContainer");
  const gs = r.graph_stats;
  if (!gs) {
    box.innerHTML = `<div class="muted-note">Enable <strong>Collect Graph Stats (--stats)</strong> in the configuration panel and click Run Analysis to populate full node/edge/tier distributions.</div>`;
    return;
  }

  const nodeRows = Object.entries(gs.node_types || {})
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td><strong>${fmtNum(v)}</strong></td></tr>`)
    .join("");
  const edgeRows = Object.entries(gs.edge_types || {})
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td><strong>${fmtNum(v)}</strong></td></tr>`)
    .join("");

  box.innerHTML = `
    <div class="stats-summary-grid">
      <div class="stat-tile"><div class="k">Avg Degree</div><div class="v">${Number(gs.avg_degree || 0).toFixed(2)}</div></div>
      <div class="stat-tile"><div class="k">Max Degree</div><div class="v">${fmtNum(gs.max_degree || 0)}</div></div>
      <div class="stat-tile"><div class="k">Tier-0</div><div class="v">${fmtNum(gs.tier0_count || 0)}</div></div>
      <div class="stat-tile"><div class="k">Tier-1</div><div class="v">${fmtNum(gs.tier1_count || 0)}</div></div>
      <div class="stat-tile"><div class="k">Tier-2</div><div class="v">${fmtNum(gs.tier2_count || 0)}</div></div>
    </div>
    <div class="bottom-grid equal">
      <table class="data-table"><thead><tr><th>Node Type</th><th>Count</th></tr></thead><tbody>${nodeRows}</tbody></table>
      <table class="data-table"><thead><tr><th>Edge Type</th><th>Count</th></tr></thead><tbody>${edgeRows}</tbody></table>
    </div>`;
}

// ── Pareto Curve & Pre-Computed Scaling Campaign SVG Charts ─────────────────

function renderLiveParetoScatter(r) {
  const container = document.getElementById("liveParetoScatterSvg");
  const front = r.pareto_front || [];
  if (!front.length) {
    container.innerHTML = `<div class="muted-note">No Pareto front data available.</div>`;
    return;
  }
  const ptsMap = new Map();
  front.forEach((p) => ptsMap.set(`${p.hops}:${p.severity}`, p));
  const pts = Array.from(ptsMap.values()).sort((a, b) => a.hops - b.hops || a.severity - b.severity);

  const minH = Math.max(0, Math.min(...pts.map((p) => p.hops)) - 1);
  const maxH = Math.max(...pts.map((p) => p.hops)) + 1;
  const maxS = Math.max(...pts.map((p) => p.severity)) + 2;
  const W = 540, H = 290, px = 60, py = 26, pw = 450, ph = 215;

  const sx = (h) => px + ((h - minH) / Math.max(1, maxH - minH)) * pw;
  const sy = (s) => py + ph - (s / maxS) * ph;

  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="height:auto;font-family:Inter,sans-serif;">`;
  for (let s = 0; s <= maxS; s += Math.max(1, Math.ceil(maxS / 5))) {
    const yy = sy(s);
    svg += `<line x1="${px}" y1="${yy}" x2="${px + pw}" y2="${yy}" stroke="#eaecf0"/>`;
    svg += `<text x="${px - 8}" y="${yy + 4}" text-anchor="end" font-size="10" fill="#6b7280">${s}</text>`;
  }
  for (let h = minH; h <= maxH; h++) {
    const xx = sx(h);
    svg += `<line x1="${xx}" y1="${py}" x2="${xx}" y2="${py + ph}" stroke="#eaecf0" stroke-dasharray="3,3"/>`;
    svg += `<text x="${xx}" y="${py + ph + 16}" text-anchor="middle" font-size="10" fill="#6b7280">${h}</text>`;
  }
  svg += `<line x1="${px}" y1="${py}" x2="${px}" y2="${py + ph}" stroke="#374151" stroke-width="1.3"/>`;
  svg += `<line x1="${px}" y1="${py + ph}" x2="${px + pw}" y2="${py + ph}" stroke="#374151" stroke-width="1.3"/>`;
  svg += `<text x="${px + pw / 2}" y="${H - 6}" text-anchor="middle" font-size="11" font-weight="600" fill="#374151">Hop Count</text>`;
  svg += `<text x="16" y="${py + ph / 2}" text-anchor="middle" font-size="11" font-weight="600" fill="#374151" transform="rotate(-90 16 ${py + ph / 2})">Cumulative Severity</text>`;

  if (pts.length > 1) {
    const pl = pts.map((p) => `${sx(p.hops)},${sy(p.severity)}`).join(" ");
    svg += `<polyline points="${pl}" fill="none" stroke="#6882f5" stroke-width="2.2" stroke-dasharray="5,4"/>`;
  }
  pts.forEach((p, idx) => {
    const x = sx(p.hops), y = sy(p.severity);
    const col = idx === 0 ? "#d9534f" : idx === pts.length - 1 ? "#1f9d6b" : "#6882f5";
    svg += `<circle cx="${x}" cy="${y}" r="6.5" fill="${col}" stroke="#ffffff" stroke-width="2"/>`;
    svg += `<text x="${x + 9}" y="${y - 6}" font-size="10" font-weight="700" fill="${col}">(${p.hops}h, sev ${p.severity})</text>`;
  });
  svg += `</svg>`;
  container.innerHTML = svg;
}

async function loadAndRenderBenchmarks() {
  try {
    const b = await apiGet("/api/benchmarks");
    state.benchmarks = b;
    renderSensitivityChart(b.weight_sensitivity || []);
    renderStrongScalingChart(b.omp_pinned || [], b.strong_scaling || [], b.isolated_mpi || []);
    renderWeakAndRemChart(b.weak_scaling || [], b.strong_scaling || []);
  } catch (err) {
    // Graceful fallback if benchmark CSVs missing
  }
}

function renderSensitivityChart(rows) {
  const div = document.getElementById("sensitivityChartSvg");
  const bars = rows
    .filter((r) => r.profile !== "default")
    .map((r) => ({
      lbl: `${r.dataset}:${r.source}`,
      prof: r.profile,
      j5: Number(r.top5_jaccard || 0),
      rho: Math.max(0, Number(r.spearman_rho || 0)),
    }));
  if (!bars.length) {
    div.innerHTML = `<div class="muted-note">Sensitivity CSV not available.</div>`;
    return;
  }
  const W = 540, H = 290, px = 52, py = 24, pw = 468, ph = 205;
  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="height:auto;font-family:Inter,sans-serif;">`;
  [0, 0.25, 0.5, 0.75, 1.0].forEach((v) => {
    const y = py + ph - v * ph;
    svg += `<line x1="${px}" y1="${y}" x2="${px + pw}" y2="${y}" stroke="#eaecf0"/>`;
    svg += `<text x="${px - 8}" y="${y + 4}" text-anchor="end" font-size="10" fill="#6b7280">${v.toFixed(2)}</text>`;
  });
  const slot = pw / bars.length;
  bars.forEach((b, i) => {
    const gx = px + i * slot;
    const bw = slot * 0.3;
    const h1 = b.j5 * ph, h2 = b.rho * ph;
    svg += `<rect x="${gx + slot * 0.16}" y="${py + ph - h1}" width="${bw}" height="${h1}" rx="3" fill="#6882f5"/>`;
    svg += `<rect x="${gx + slot * 0.5}" y="${py + ph - h2}" width="${bw}" height="${h2}" rx="3" fill="#1f9d6b"/>`;
    svg += `<text x="${gx + slot / 2}" y="${py + ph + 15}" text-anchor="middle" font-size="9" font-weight="600" fill="#374151">${esc(b.prof.slice(0, 4))}</text>`;
    svg += `<text x="${gx + slot / 2}" y="${py + ph + 28}" text-anchor="middle" font-size="8" fill="#9ca3af">${esc(b.lbl)}</text>`;
  });
  svg += `<rect x="${px}" y="6" width="10" height="10" rx="2" fill="#6882f5"/><text x="${px + 14}" y="15" font-size="10" fill="#374151">Top-5 Jaccard</text>`;
  svg += `<rect x="${px + 110}" y="6" width="10" height="10" rx="2" fill="#1f9d6b"/><text x="${px + 124}" y="15" font-size="10" fill="#374151">Spearman &rho;</text>`;
  svg += `</svg>`;
  div.innerHTML = svg;
}

function renderStrongScalingChart(p2Rows, p3Rows, isoRows) {
  const div = document.getElementById("strongScalingChartSvg");
  const serP2 = p2Rows.find((r) => r.algorithm === "Pareto_Serial");
  const serP3 = p3Rows.find((r) => r.dataset === "large" && r.algorithm === "Pareto_Serial");
  const mpi1r = isoRows.find((r) => r.algorithm === "Pareto_MPI" && r.ranks === "1");
  if (!serP2 && !serP3) {
    div.innerHTML = `<div class="muted-note">Strong scaling CSV not available.</div>`;
    return;
  }

  const W = 540, H = 290, px = 52, py = 26, pw = 450, ph = 215;
  const maxS = 4.2;
  const sx = (w) => px + ((w - 0.5) / 8.0) * pw;
  const sy = (s) => py + ph - (s / maxS) * ph;

  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="height:auto;font-family:Inter,sans-serif;">`;
  [0, 1, 2, 3, 4].forEach((v) => {
    const y = sy(v);
    svg += `<line x1="${px}" y1="${y}" x2="${px + pw}" y2="${y}" stroke="#eaecf0"/>`;
    svg += `<text x="${px - 8}" y="${y + 4}" text-anchor="end" font-size="10" fill="#6b7280">${v}×</text>`;
  });
  [1, 2, 4, 8].forEach((w) => {
    const x = sx(w);
    svg += `<line x1="${x}" y1="${py}" x2="${x}" y2="${py + ph}" stroke="#eaecf0" stroke-dasharray="3,3"/>`;
    svg += `<text x="${x}" y="${py + ph + 16}" text-anchor="middle" font-size="10" fill="#6b7280">${w}</text>`;
  });
  svg += `<polyline points="${sx(1)},${sy(1)} ${sx(4)},${sy(4)}" fill="none" stroke="#9ca3af" stroke-width="1.5" stroke-dasharray="5,4"/>`;

  const plotLine = (pts, color) => {
    if (!pts.length) return;
    svg += `<polyline points="${pts.map(([x, y]) => `${sx(x)},${sy(y)}`).join(" ")}" fill="none" stroke="${color}" stroke-width="2.4"/>`;
    pts.forEach(([x, y]) => {
      svg += `<circle cx="${sx(x)}" cy="${sy(y)}" r="4.5" fill="${color}" stroke="#fff" stroke-width="1.5"/>`;
    });
  };

  if (serP2) {
    const pts = p2Rows.filter((r) => r.algorithm === "Pareto_OMP").map((r) => [Number(r.threads), Number(serP2.median_ms) / Number(r.median_ms)]).sort((a, b) => a[0] - b[0]);
    plotLine(pts, "#6882f5");
  }
  if (serP3) {
    const mpiPts = [];
    if (mpi1r) mpiPts.push([1, Number(serP3.median_ms) / Number(mpi1r.median_ms)]);
    p3Rows.filter((r) => r.dataset === "large" && r.algorithm === "Pareto_MPI" && r.threads === "1" && r.partition === "range")
      .forEach((r) => mpiPts.push([Number(r.ranks), Number(serP3.median_ms) / Number(r.median_ms)]));
    mpiPts.sort((a, b) => a[0] - b[0]);
    plotLine(mpiPts, "#d9534f");

    const hyb = p3Rows.find((r) => r.dataset === "large" && r.algorithm === "Pareto_MPI" && r.ranks === "2" && r.threads === "2" && r.partition === "hash");
    if (hyb) {
      const hy = Number(serP3.median_ms) / Number(hyb.median_ms);
      svg += `<circle cx="${sx(4)}" cy="${sy(hy)}" r="6" fill="#1f9d6b" stroke="#fff" stroke-width="1.8"/>`;
      svg += `<text x="${sx(4) + 10}" y="${sy(hy) + 4}" font-size="10" font-weight="700" fill="#1f9d6b">Hybrid 2×2T (${hy.toFixed(2)}×)</text>`;
    }
  }
  svg += `<text x="${px + pw / 2}" y="${H - 6}" text-anchor="middle" font-size="11" font-weight="600" fill="#374151">Workers (Threads or Ranks)</text>`;
  svg += `<rect x="${px}" y="6" width="10" height="10" rx="2" fill="#6882f5"/><text x="${px + 14}" y="15" font-size="10" fill="#374151">OpenMP Pinned</text>`;
  svg += `<rect x="${px + 115}" y="6" width="10" height="10" rx="2" fill="#d9534f"/><text x="${px + 129}" y="15" font-size="10" fill="#374151">MPI Pure (Range)</text>`;
  svg += `<rect x="${px + 245}" y="6" width="10" height="10" rx="2" fill="#1f9d6b"/><text x="${px + 259}" y="15" font-size="10" fill="#374151">Hybrid 2×2T</text>`;
  svg += `</svg>`;
  div.innerHTML = svg;
}

function renderWeakAndRemChart(weakRows, strongRows) {
  const div = document.getElementById("weakAndRemChartSvg");
  if (!weakRows.length) {
    div.innerHTML = `<div class="muted-note">Weak scaling CSV not available.</div>`;
    return;
  }
  const pairs = ["1", "2", "4"].map((rk) => ({
    lbl: rk === "1" ? "1R (250K)" : rk === "2" ? "2R (500K)" : "4R (1M)",
    h: Number(weakRows.find((r) => r.ranks === rk && r.partition === "hash")?.median_ms || 0),
    l: Number(weakRows.find((r) => r.ranks === rk && r.partition === "locality")?.median_ms || 0),
  }));
  const maxV = Math.max(...pairs.flatMap((p) => [p.h, p.l]), 180);
  const W = 540, H = 290, px = 56, py = 26, pw = 455, ph = 205;
  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="height:auto;font-family:Inter,sans-serif;">`;
  for (let i = 0; i <= 4; i++) {
    const v = (maxV * i) / 4;
    const y = py + ph - (i / 4) * ph;
    svg += `<line x1="${px}" y1="${y}" x2="${px + pw}" y2="${y}" stroke="#eaecf0"/>`;
    svg += `<text x="${px - 8}" y="${y + 4}" text-anchor="end" font-size="10" fill="#6b7280">${Math.round(v)} ms</text>`;
  }
  const slot = pw / pairs.length;
  pairs.forEach((p, i) => {
    const gx = px + i * slot;
    const bw = slot * 0.28;
    const h1 = (p.h / maxV) * ph, h2 = (p.l / maxV) * ph;
    svg += `<rect x="${gx + slot * 0.18}" y="${py + ph - h1}" width="${bw}" height="${h1}" rx="4" fill="#d9534f"/>`;
    svg += `<text x="${gx + slot * 0.18 + bw / 2}" y="${py + ph - h1 - 5}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#d9534f">${p.h.toFixed(1)}</text>`;
    svg += `<rect x="${gx + slot * 0.52}" y="${py + ph - h2}" width="${bw}" height="${h2}" rx="4" fill="#1f9d6b"/>`;
    svg += `<text x="${gx + slot * 0.52 + bw / 2}" y="${py + ph - h2 - 5}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#1f9d6b">${p.l.toFixed(1)}</text>`;
    svg += `<text x="${gx + slot / 2}" y="${py + ph + 18}" text-anchor="middle" font-size="11" font-weight="600" fill="#374151">${p.lbl}</text>`;
  });
  svg += `<rect x="${px}" y="6" width="10" height="10" rx="2" fill="#d9534f"/><text x="${px + 14}" y="15" font-size="10" fill="#374151">Hash Partition</text>`;
  svg += `<rect x="${px + 115}" y="6" width="10" height="10" rx="2" fill="#1f9d6b"/><text x="${px + 129}" y="15" font-size="10" fill="#374151">Locality (LDG) — 27.7% faster @ 4R</text>`;
  svg += `</svg>`;
  div.innerHTML = svg;
}

// ── Verbatim CLI Output & Raw JSON View ─────────────────────────────────────

function renderCliConsole() {
  const rd = state.runData;
  const cmdBox = document.getElementById("cliCommandBox");
  const cliPre = document.getElementById("cliTranscriptPre");
  const jsonPre = document.getElementById("rawJsonPre");
  const metaSub = document.getElementById("cliWallTime");

  if (rd) {
    cmdBox.textContent = rd.command || "";
    cliPre.innerHTML = rd.cli_html || esc(rd.cli_text || "");
    metaSub.textContent = `Exit code ${rd.exit_code} · End-to-end wall time: ${rd.wall_ms} ms`;
  } else {
    cmdBox.textContent = "Showing pre-loaded Phase 4 snapshot. Click 'Run Analysis' to execute live C++ CLI.";
    cliPre.textContent = "Snapshot loaded from benchmarks/results/phase4_demo_large.json.\nClick 'Run Analysis' above to execute ./build/sopf or mpirun live and capture verbatim terminal stdout.";
  }

  jsonPre.textContent = state.result ? JSON.stringify(state.result, null, 2) : "{}";
}

// ── Modals: Custom Graph Gen, BloodHound Upload & Live CTest ────────────────

function setupModals() {
  const importModal = document.getElementById("importModal");
  const openImport = () => importModal.classList.remove("hidden");
  document.getElementById("btnOpenImportModal").addEventListener("click", openImport);
  document.getElementById("btnTopImport").addEventListener("click", openImport);
  document.getElementById("btnCloseModal").addEventListener("click", () => importModal.classList.add("hidden"));

  document.querySelectorAll("#modalTabs .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#modalTabs .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      const tab = btn.dataset.mtab;
      document.getElementById("modalPaneGen").classList.toggle("active", tab === "gen");
      document.getElementById("modalPaneBh").classList.toggle("active", tab === "bh");
    });
  });

  document.getElementById("btnGenerateSubmit").addEventListener("click", async () => {
    const st = document.getElementById("genStatusText");
    const btn = document.getElementById("btnGenerateSubmit");
    btn.disabled = true;
    st.textContent = "Generating synthetic graph...";
    try {
      const resp = await apiPost("/api/generate-dataset", {
        name: document.getElementById("genName").value,
        nodes: Number(document.getElementById("genNodes").value),
        edge_factor: Number(document.getElementById("genEdgeFactor").value),
        misconfigs: Number(document.getElementById("genMisconfigs").value),
        seed: Number(document.getElementById("genSeed").value),
      });
      await refreshDatasets(resp.dataset_key);
      importModal.classList.add("hidden");
      st.textContent = "";
      setStatus("ready", `Loaded ${resp.dataset_key} (${resp.dataset.nodes}n / ${resp.dataset.edges}e)`);
    } catch (err) {
      st.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btnImportBhSubmit").addEventListener("click", async () => {
    const input = document.getElementById("bhFiles");
    const st = document.getElementById("bhStatusText");
    const btn = document.getElementById("btnImportBhSubmit");
    if (!input.files || !input.files.length) {
      st.textContent = "Please choose one or more .json files first.";
      return;
    }
    btn.disabled = true;
    st.textContent = "Reading & converting BloodHound JSON...";
    try {
      const files = [];
      for (const file of input.files) {
        const content = await file.text();
        files.push({ name: file.name, content });
      }
      const resp = await apiPost("/api/import-bloodhound", {
        name: document.getElementById("bhName").value,
        files,
      });
      await refreshDatasets(resp.dataset_key);
      importModal.classList.add("hidden");
      st.textContent = "";
      setStatus("ready", `Imported ${resp.dataset_key} (${resp.dataset.nodes}n / ${resp.dataset.edges}e)`);
    } catch (err) {
      st.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  const testModal = document.getElementById("testModal");
  const runTests = async () => {
    testModal.classList.remove("hidden");
    document.getElementById("testModalSub").textContent = "Executing CTest (1R, 2R, 4R parity checks)...";
    document.getElementById("testOutputPre").textContent = "Running ctest --output-on-failure inside ./build ...";
    try {
      const resp = await apiPost("/api/run-tests", {});
      document.getElementById("testModalSub").textContent = resp.ok
        ? "All CTest targets passed cleanly."
        : `CTest failed (exit code ${resp.exit_code}).`;
      document.getElementById("testOutputPre").textContent = resp.output;
    } catch (err) {
      document.getElementById("testOutputPre").textContent = `Error: ${err.message}`;
    }
  };
  document.getElementById("btnRunTestsTop").addEventListener("click", runTests);
  document.getElementById("btnRunTestsSide").addEventListener("click", runTests);
  document.getElementById("btnCloseTestModal").addEventListener("click", () => testModal.classList.add("hidden"));
}

// ── Initialization ──────────────────────────────────────────────────────────

async function init() {
  // Navigation switching
  document.querySelectorAll(".nav-item[data-view], .top-tab[data-view], [data-jump-view]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view || btn.dataset.jumpView));
  });

  // Sidebar collapse toggle
  document.getElementById("sidebarToggle").addEventListener("click", () => {
    state.sidebarExpanded = !state.sidebarExpanded;
    document.getElementById("sidebar").classList.toggle("expanded", state.sidebarExpanded);
  });

  // Config panel collapse toggle
  document.getElementById("btnToggleConfig").addEventListener("click", () => {
    const card = document.getElementById("configCard");
    const collapsed = card.classList.toggle("collapsed");
    document.getElementById("btnToggleConfig").textContent = collapsed ? "Show Configuration" : "Hide Configuration";
  });

  // Thread / Rank / Partition segmented controls
  bindSegmented("ompThreadPills", 4, "inpOmpThreads", (v) => { state.ompThreads = Number(v); });
  bindSegmented("mpiRankPills", 2, "inpMpiRanks", (v) => { state.mpiRanks = Number(v); updateHybridWorkerBadge(); });
  bindSegmented("mpiThreadPills", 2, "inpMpiThreads", (v) => { state.mpiThreads = Number(v); updateHybridWorkerBadge(); });
  bindSegmented("partitionPills", "locality", null, (v) => { state.partition = v; });

  bindSegmented("donutModePills", "mpi", null, (v) => {
    state.activeDonutMode = v;
    if (state.result) renderDonutChart(state.result);
  });
  bindSegmented("frontTabPills", "best", null, (v) => {
    state.activeFrontTab = v;
    if (state.result) renderParetoTableAndTelemetry(state.result);
  });

  document.getElementById("selDataset").addEventListener("change", (e) => loadDatasetEndpoints(e.target.value));
  document.getElementById("btnRunAnalysis").addEventListener("click", runLiveAnalysis);
  document.getElementById("remSearchInput").addEventListener("input", filterFullRemediations);

  // Console copy & export actions
  document.getElementById("btnCopyCmd").addEventListener("click", () => {
    navigator.clipboard?.writeText(document.getElementById("cliCommandBox").textContent);
  });
  document.getElementById("btnCopyCli").addEventListener("click", () => {
    navigator.clipboard?.writeText(state.runData?.cli_text || "");
  });
  document.getElementById("btnDownloadJson").addEventListener("click", () => {
    if (!state.result) return;
    const blob = new Blob([JSON.stringify(state.result, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `sopf_${document.getElementById("selDataset").value}.json`;
    a.click();
  });

  setupModals();

  try {
    await refreshDatasets();
    document.getElementById("hwBadge").textContent = `Logical CPUs: ${state.config.cpu_count} | Engine: ${state.config.binary_ready ? "Compiled" : "Missing"}`;
    if (state.config.default_result) {
      state.result = state.config.default_result;
      renderAllViews();
    }
    loadAndRenderBenchmarks();
  } catch (err) {
    showError(`Failed to connect to SOPF backend: ${err.message}`);
    setStatus("error", "Backend offline");
  }
}

document.addEventListener("DOMContentLoaded", init);
