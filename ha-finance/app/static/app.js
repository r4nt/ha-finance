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
      const rows = Array.from(tbody.querySelectorAll("tr[data-search]"));
      const countEl = document.querySelector(`[data-filter-count="${tableId}"]`);
      const moreBtn = document.querySelector(`[data-filter-more="${tableId}"]`);
      const pageSize = parseInt(table.getAttribute("data-page-size") || "50", 10);
      let visibleLimit = pageSize;

      function render() {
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
  });
})();
