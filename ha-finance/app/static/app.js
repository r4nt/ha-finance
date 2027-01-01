/* ha-finance — Lightweight Self-Hosted UI Enhancements (zero external deps, CSP script-src 'self') */
(() => {
  "use strict";

  const THEME_KEY = "ha_finance_theme";

  /* 1. Theme (Auto / Light / Dark) */
  function applyTheme(mode) {
    const root = document.documentElement;
    if (mode === "light" || mode === "dark") {
      root.setAttribute("data-theme", mode);
    } else {
      root.removeAttribute("data-theme");
      mode = "auto";
    }
    document.querySelectorAll("[data-theme-set]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-theme-set") === mode);
    });
  }

  try {
    applyTheme(localStorage.getItem(THEME_KEY) || "auto");
  } catch (_) {
    applyTheme("auto");
  }

  document.addEventListener("DOMContentLoaded", () => {
    try {
      applyTheme(localStorage.getItem(THEME_KEY) || "auto");
    } catch (_) {
      applyTheme("auto");
    }

    document.querySelectorAll("[data-theme-set]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.getAttribute("data-theme-set") || "auto";
        try {
          localStorage.setItem(THEME_KEY, mode);
        } catch (_) {
          // ignore storage errors in restricted iframes
        }
        applyTheme(mode);
      });
    });

    /* 2. Mobile Sidebar Drawer */
    const openNavBtn = document.querySelector("[data-sidebar-toggle]");
    const backdrop = document.querySelector("[data-sidebar-backdrop]");
    if (openNavBtn) {
      openNavBtn.addEventListener("click", () => {
        document.body.classList.toggle("sidebar-open");
      });
    }
    if (backdrop) {
      backdrop.addEventListener("click", () => {
        document.body.classList.remove("sidebar-open");
      });
    }

    /* 3. Instant Tabs (with URL hash persistence) */
    document.querySelectorAll("[data-tabs]").forEach((container) => {
      const buttons = Array.from(container.querySelectorAll(":scope > .tabs [data-tab-target]"));
      const panels = Array.from(container.querySelectorAll(":scope > [data-tab-panel]"));
      if (!buttons.length || !panels.length) return;

      function activate(id, updateHash) {
        const exists = buttons.some((b) => b.getAttribute("data-tab-target") === id);
        const targetId = exists ? id : buttons[0].getAttribute("data-tab-target");
        buttons.forEach((b) => {
          const isActive = b.getAttribute("data-tab-target") === targetId;
          b.classList.toggle("active", isActive);
          b.setAttribute("aria-selected", isActive ? "true" : "false");
        });
        panels.forEach((p) => {
          p.hidden = p.getAttribute("data-tab-panel") !== targetId;
        });
        if (updateHash && targetId) {
          try {
            history.replaceState(null, "", "#" + targetId);
          } catch (_) {
            // ignore
          }
        }
      }

      buttons.forEach((btn) => {
        btn.addEventListener("click", () => {
          activate(btn.getAttribute("data-tab-target"), true);
        });
      });

      const hash = (window.location.hash || "").replace(/^#/, "");
      const defaultTab = container.getAttribute("data-default-tab") || "";
      activate(hash || defaultTab, false);

      window.addEventListener("hashchange", () => {
        const h = (window.location.hash || "").replace(/^#/, "");
        if (h) activate(h, false);
      });
    });

    /* 4. Modals / Drawers */
    function closeAllModals() {
      document.querySelectorAll(".modal-backdrop").forEach((m) => {
        m.hidden = true;
      });
    }

    document.querySelectorAll("[data-open-modal]").forEach((trigger) => {
      trigger.addEventListener("click", () => {
        const id = trigger.getAttribute("data-open-modal");
        const modal = id ? document.getElementById(id) : null;
        if (modal) {
          modal.hidden = false;
          const focusable = modal.querySelector("input:not([type=hidden]), select, button");
          if (focusable) focusable.focus();
        }
      });
    });

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", closeAllModals);
    });

    document.querySelectorAll(".modal-backdrop").forEach((modal) => {
      modal.addEventListener("click", (ev) => {
        if (ev.target === modal) modal.hidden = true;
      });
    });

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        closeAllModals();
        document.body.classList.remove("sidebar-open");
      }
    });

    /* 5. Immediate Click / Submit Loading State on POST Forms */
    document.querySelectorAll('form[method="post"], form[method="POST"]').forEach((form) => {
      form.addEventListener("submit", (ev) => {
        const submitter = ev.submitter || form.querySelector('button[type="submit"], button:not([type])');
        if (submitter && !submitter.hasAttribute("data-no-loading")) {
          submitter.classList.add("is-loading");
        }
      });
    });

    /* 6. One-Click Copy Buttons */
    document.querySelectorAll("[data-copy-text]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const text = btn.getAttribute("data-copy-text") || "";
        const orig = btn.textContent;
        try {
          await navigator.clipboard.writeText(text);
          btn.textContent = "Copied";
          setTimeout(() => {
            btn.textContent = orig;
          }, 1500);
        } catch (_) {
          btn.textContent = "Select & Copy";
          setTimeout(() => {
            btn.textContent = orig;
          }, 1500);
        }
      });
    });

    /* 7. Client-Side Instant Search + Pagination for Long Tables (Vault & Brokerage Events) */
    document.querySelectorAll("[data-filter-table]").forEach((input) => {
      const tableId = input.getAttribute("data-filter-table");
      const table = tableId ? document.getElementById(tableId) : null;
      if (!table) return;
      const tbody = table.querySelector("tbody");
      if (!tbody) return;
      const countEl = document.querySelector(`[data-filter-count="${tableId}"]`);
      const moreBtn = document.querySelector(`[data-filter-more="${tableId}"]`);
      const pageSize = parseInt(table.getAttribute("data-page-size") || "50", 10);
      let visibleLimit = pageSize;

      function render() {
        const rows = Array.from(tbody.querySelectorAll("tr[data-search]"));
        const q = (input.value || "").trim().toLowerCase();
        const terms = q ? q.split(/\s+/).filter(Boolean) : [];
        let matched = 0;
        let shown = 0;
        rows.forEach((row) => {
          const hay = row.getAttribute("data-search") || "";
          const ok = terms.every((t) => hay.includes(t));
          if (ok) {
            matched += 1;
            if (q || shown < visibleLimit) {
              row.hidden = false;
              shown += 1;
            } else {
              row.hidden = true;
            }
          } else {
            row.hidden = true;
          }
        });
        if (countEl) {
          countEl.textContent =
            shown < matched
              ? `Showing ${shown} of ${matched} matching`
              : `${matched} item${matched === 1 ? "" : "s"}`;
        }
        if (moreBtn) {
          const remaining = matched - shown;
          moreBtn.hidden = remaining <= 0 || Boolean(q);
          if (remaining > 0) {
            moreBtn.textContent = `Show ${Math.min(pageSize, remaining)} more (${remaining} left)`;
          }
        }
      }

      input.addEventListener("input", render);
      table.addEventListener("table-sorted", () => {
        visibleLimit = pageSize;
        render();
      });
      if (moreBtn) {
        moreBtn.addEventListener("click", () => {
          visibleLimit += pageSize;
          render();
        });
      }
      render();
    });

    /* 8. Interactive Tooltips on Allocation Segments */
    const tooltip = document.createElement("div");
    tooltip.className = "chart-tooltip";
    document.body.appendChild(tooltip);

    document.querySelectorAll("[data-tooltip]").forEach((el) => {
      el.addEventListener("mouseenter", (ev) => {
        tooltip.textContent = el.getAttribute("data-tooltip") || "";
        tooltip.classList.add("visible");
        positionTooltip(ev);
      });
      el.addEventListener("mousemove", positionTooltip);
      el.addEventListener("mouseleave", () => {
        tooltip.classList.remove("visible");
      });
    });

    function positionTooltip(ev) {
      const x = Math.min(ev.clientX + 12, window.innerWidth - tooltip.offsetWidth - 12);
      const y = Math.max(8, ev.clientY - tooltip.offsetHeight - 10);
      tooltip.style.left = x + "px";
      tooltip.style.top = y + "px";
    }

    /* 9. Deep-Link Auto-Open (<details> cards & modals via URL #hash) */
    function openHashTarget() {
      const rawHash = (window.location.hash || "").replace(/^#/, "");
      if (!rawHash) return;
      const target = document.getElementById(rawHash);
      if (!target) return;
      if (target.tagName === "DETAILS") {
        target.open = true;
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      } else if (target.classList.contains("modal-backdrop")) {
        target.hidden = false;
        const params = new URLSearchParams(window.location.search);
        const prov = params.get("provider");
        if (prov) {
          const sel = target.querySelector('select[name="provider"]');
          if (sel && Array.from(sel.options).some((o) => o.value === prov)) {
            sel.value = prov;
          }
        }
        const focusable = target.querySelector("input:not([type=hidden]), select, button");
        if (focusable) focusable.focus();
      } else {
        const parentDetails = target.closest("details");
        if (parentDetails) parentDetails.open = true;
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }
    openHashTarget();
    window.addEventListener("hashchange", openHashTarget);

    /* 10. CSP-Safe Auto-Submit for GET Filter Dropdowns & Checkboxes (preserves active #tab hash) */
    function preserveTabHash(form) {
      if (window.location.hash && (form.method || "get").toLowerCase() === "get") {
        const baseAction = (form.getAttribute("action") || window.location.pathname).split("#")[0];
        form.setAttribute("action", baseAction + window.location.hash);
      }
    }

    document.querySelectorAll('form[method="get"], form[method="GET"]').forEach((form) => {
      form.addEventListener("submit", () => preserveTabHash(form));
    });

    document.querySelectorAll("[data-auto-submit]").forEach((el) => {
      el.addEventListener("change", () => {
        const form = el.closest("form");
        if (!form) return;
        preserveTabHash(form);
        form.submit();
      });
    });

    /* 10.5. CSP-Safe Clickable Drill-Down Table Rows */
    document.querySelectorAll("tr[data-row-href]").forEach((row) => {
      row.addEventListener("click", (ev) => {
        if (ev.target.closest("a, button, input, select, summary, details")) return;
        const sel = window.getSelection ? window.getSelection().toString() : "";
        if (sel) return;
        const href = row.getAttribute("data-row-href");
        if (!href) return;
        if (ev.metaKey || ev.ctrlKey) {
          window.open(href, "_blank", "noopener");
        } else {
          window.location.assign(href);
        }
      });
    });

    /* 11. Universal Click-to-Sort on All Flat Tables */
    const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?/;
    const NUM_CLEAN_RE = /^([+\-\u2212])?\s*[€$£]?\s*(\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)\s*(?:%|€|\$|£|EUR|USD|CHF|GBP|KiB|MiB|sh|txs?|d|days?|yrs?)?$/i;

    function primaryCellText(td) {
      if (td.hasAttribute("data-sort-value")) {
        return (td.getAttribute("data-sort-value") || "").trim();
      }
      // Clone without nested <details> tables/lists so primary cell value parses cleanly
      let text = "";
      if (td.querySelector("details")) {
        const clone = td.cloneNode(true);
        clone.querySelectorAll("details").forEach((d) => d.remove());
        text = clone.textContent || "";
      } else {
        text = td.textContent || "";
      }
      // Use first non-empty line when a cell stacks primary value + secondary muted subtitle
      const lines = text
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      return (lines[0] || "").replace(/\s+/g, " ").trim();
    }

    function parseSortKey(td) {
      const raw = primaryCellText(td);
      if (!raw || raw === "—" || raw === "-" || raw === "N/A") {
        return { kind: "empty", v: 0 };
      }
      const dm = raw.match(ISO_DATE_RE);
      if (dm) {
        return { kind: "date", v: dm[0].replace("T", " ") };
      }
      // Normalize Unicode minus & strip leading currency before sign (e.g. "+€1,234.56" -> "+1,234.56")
      const norm = raw
        .replace(/\u2212/g, "-")
        .replace(/^([+\-])\s*[€$£]\s*/, "$1")
        .replace(/^[€$£]\s*/, "")
        .trim();
      const nm = norm.match(NUM_CLEAN_RE);
      if (nm) {
        const sign = nm[1] === "-" ? -1 : 1;
        const val = parseFloat(nm[2].replace(/,/g, ""));
        if (!Number.isNaN(val)) {
          return { kind: "num", v: sign * val };
        }
      }
      return { kind: "str", v: raw.toLowerCase() };
    }

    document.querySelectorAll("table:not([data-no-sort])").forEach((table) => {
      const thead = table.tHead;
      const tbody = table.tBodies && table.tBodies[0];
      if (!thead || !tbody) return;
      const headerRow = thead.rows[thead.rows.length - 1];
      if (!headerRow) return;
      const ths = Array.from(headerRow.cells);
      if (!ths.length) return;

      const bodyRows = Array.from(tbody.rows);
      if (bodyRows.length < 2) return;
      if (bodyRows.some((r) => r.cells.length === 1 && r.cells[0].colSpan > 1)) return;

      ths.forEach((th, colIdx) => {
        const label = (th.textContent || "").trim().toLowerCase();
        if (!label || label === "actions" || label === "report" || th.hasAttribute("data-no-sort")) {
          return;
        }
        th.classList.add("sortable");
        th.setAttribute("aria-sort", "none");
        th.setAttribute("tabindex", "0");

        function doSort() {
          const allRows = Array.from(tbody.rows);
          const pinnedSubtotals = allRows.filter((r) => r.classList.contains("row-subtotal"));
          const pinnedTotals = allRows.filter((r) => r.classList.contains("row-total"));
          const sortable = allRows.filter(
            (r) => !r.classList.contains("row-subtotal") && !r.classList.contains("row-total")
          );
          if (sortable.length < 2) return;

          const keyed = sortable.map((row, idx) => ({
            row,
            idx,
            key: row.cells[colIdx] ? parseSortKey(row.cells[colIdx]) : { kind: "empty", v: 0 },
          }));

          const nonEmpty = keyed.filter((k) => k.key.kind !== "empty");
          const isNumericOrDate =
            th.classList.contains("num") ||
            (nonEmpty.length > 0 &&
              nonEmpty.every((k) => k.key.kind === "num" || k.key.kind === "date"));

          const current = th.getAttribute("aria-sort");
          let nextDir;
          if (current === "none" || !current) {
            nextDir = isNumericOrDate ? "descending" : "ascending";
          } else {
            nextDir = current === "ascending" ? "descending" : "ascending";
          }
          const mult = nextDir === "ascending" ? 1 : -1;

          ths.forEach((other) => {
            if (other.classList.contains("sortable")) {
              other.setAttribute("aria-sort", other === th ? nextDir : "none");
            }
          });

          keyed.sort((a, b) => {
            const ka = a.key;
            const kb = b.key;
            if (ka.kind === "empty" && kb.kind === "empty") return a.idx - b.idx;
            if (ka.kind === "empty") return 1;
            if (kb.kind === "empty") return -1;
            let cmp = 0;
            if (ka.kind === "num" && kb.kind === "num") {
              cmp = ka.v - kb.v;
            } else if (ka.kind === "date" && kb.kind === "date") {
              cmp = ka.v < kb.v ? -1 : ka.v > kb.v ? 1 : 0;
            } else {
              cmp = String(ka.v).localeCompare(String(kb.v), undefined, {
                numeric: true,
                sensitivity: "base",
              });
            }
            return cmp !== 0 ? cmp * mult : a.idx - b.idx;
          });

          const frag = document.createDocumentFragment();
          keyed.forEach((item) => frag.appendChild(item.row));
          pinnedSubtotals.forEach((r) => frag.appendChild(r));
          pinnedTotals.forEach((r) => frag.appendChild(r));
          tbody.appendChild(frag);
          table.dispatchEvent(new CustomEvent("table-sorted"));
        }

        th.addEventListener("click", doSort);
        th.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            doSort();
          }
        });
      });
    });

    /* 12. Chunked Backup Restore Upload (bypasses HA Ingress 16 MiB body cap & 60s timeout) */
    document.querySelectorAll("form[data-chunked-backup-form]").forEach((form) => {
      form.addEventListener("submit", async (ev) => {
        const fileInput = form.querySelector('input[type="file"]');
        const confirmBox = form.querySelector('input[name="confirm_replace"]');
        const credsBox = form.querySelector('input[name="restore_credentials"]');
        const submitBtn = form.querySelector('button[type="submit"]');
        const progWrap = document.getElementById("backup-upload-progress");
        const progBar = document.getElementById("backup-upload-bar");
        const progText = document.getElementById("backup-upload-status");
        const file = fileInput && fileInput.files ? fileInput.files[0] : null;
        if (!file || (confirmBox && !confirmBox.checked)) return;

        ev.preventDefault();
        const base = (form.getAttribute("data-base") || "").replace(/\/+$/, "");
        const csrfMeta = document.querySelector('meta[name="ha-csrf"]');
        const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
        const csrfHeaders = csrfToken ? { "X-CSRF-Token": csrfToken } : {};
        const setStatus = (text, pct, isErr) => {
          if (progWrap) progWrap.hidden = false;
          if (progBar && typeof pct === "number") {
            progBar.max = 100;
            progBar.value = Math.max(0, Math.min(100, pct));
          }
          if (progText) {
            progText.textContent = text;
            progText.style.color = isErr ? "var(--danger, #c62828)" : "";
          }
        };

        if (submitBtn) submitBtn.disabled = true;
        try {
          const totalMiB = (file.size / (1024 * 1024)).toFixed(1);
          setStatus(`Starting chunked upload (${totalMiB} MiB)...`, 0, false);

          const startFd = new FormData();
          startFd.append("total_bytes", String(file.size));
          startFd.append("confirm_replace", "1");
          const startResp = await fetch(`${base}/backup/import/start`, {
            method: "POST",
            headers: csrfHeaders,
            body: startFd,
            credentials: "same-origin",
          });
          const startData = await startResp.json().catch(() => ({}));
          if (!startResp.ok || !startData.upload_id) {
            throw new Error(startData.detail || `Start failed (HTTP ${startResp.status})`);
          }

          const uploadId = startData.upload_id;
          const chunkSize = Number(startData.chunk_size) || 8 * 1024 * 1024;
          const totalChunks = Math.max(1, Math.ceil(file.size / chunkSize));

          for (let idx = 0; idx < totalChunks; idx += 1) {
            const start = idx * chunkSize;
            const end = Math.min(file.size, start + chunkSize);
            const slice = file.slice(start, end);
            const chunkFd = new FormData();
            chunkFd.append("upload_id", uploadId);
            chunkFd.append("chunk_index", String(idx));
            chunkFd.append("chunk", slice, `chunk_${idx}.bin`);

            const pct = Math.round((end / file.size) * 85);
            const sentMiB = (end / (1024 * 1024)).toFixed(1);
            setStatus(
              `Uploading chunk ${idx + 1}/${totalChunks} (${sentMiB} / ${totalMiB} MiB)...`,
              pct,
              false
            );
            const chunkResp = await fetch(`${base}/backup/import/chunk`, {
              method: "POST",
              headers: csrfHeaders,
              body: chunkFd,
              credentials: "same-origin",
            });
            const chunkData = await chunkResp.json().catch(() => ({}));
            if (!chunkResp.ok) {
              throw new Error(
                chunkData.detail || `Chunk ${idx + 1} failed (HTTP ${chunkResp.status})`
              );
            }
          }

          setStatus("Upload complete. Starting restore...", 90, false);
          const commitFd = new FormData();
          commitFd.append("upload_id", uploadId);
          commitFd.append("confirm_replace", "1");
          if (credsBox && credsBox.checked) {
            commitFd.append("restore_credentials", "1");
          }
          const commitResp = await fetch(`${base}/backup/import/commit`, {
            method: "POST",
            headers: csrfHeaders,
            body: commitFd,
            credentials: "same-origin",
          });
          const commitData = await commitResp.json().catch(() => ({}));
          if (!commitResp.ok) {
            throw new Error(commitData.detail || `Restore failed (HTTP ${commitResp.status})`);
          }

          while (true) {
            await new Promise((r) => setTimeout(r, 1500));
            const stResp = await fetch(`${base}/backup/import/status`, {
              credentials: "same-origin",
            });
            const stData = await stResp.json().catch(() => ({}));
            if (stData.status === "done") {
              setStatus(stData.message || "Restore complete!", 100, false);
              window.location.href = stData.redirect || `${base}/backup`;
              return;
            }
            if (stData.status === "error") {
              throw new Error(stData.message || "Restore failed");
            }
            const elapsed = stData.elapsed_sec ? ` (${Math.round(stData.elapsed_sec)}s)` : "";
            setStatus(
              `${stData.message || "Restoring database & vault..."}${elapsed}`,
              95,
              false
            );
          }
        } catch (err) {
          setStatus(err instanceof Error ? err.message : String(err), 0, true);
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    });
  });
})();
