/*
 * Wspolne funkcje pomocnicze.
 * ZASADA BEZPIECZENSTWA: dane z artefaktow (URL-e, tytuly stron, polecenia) pochodza z badanego
 * systemu i moga byc spreparowane. Wstawiamy je WYLACZNIE przez textContent (funkcja el), nigdy innerHTML.
 */
"use strict";

window.FT = (function () {
  /** Tworzy element DOM: el('td', {class: 'x'}, 'tekst' | Node | [dzieci]). */
  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === "class") node.className = value;
        // Styl przez CSSOM - atrybut style= bylby zablokowany przez CSP (style-src 'self')
        else if (key === "style") node.style.cssText = value;
        else if (key === "dataset") Object.assign(node.dataset, value);
        else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
        else node.setAttribute(key, value === true ? "" : String(value));
      }
    }
    for (const child of [].concat(children === undefined ? [] : children)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  async function api(path, options) {
    const response = await fetch(path, Object.assign({ headers: { Accept: "application/json" } }, options || {}));
    if (!response.ok) {
      let detail = response.statusText;
      try { detail = (await response.json()).detail || detail; } catch (_) { /* brak JSON */ }
      throw new Error(detail);
    }
    return response.status === 204 ? null : response.json();
  }

  let toastTimer = null;
  function toast(message, isError) {
    const box = document.getElementById("toast");
    if (!box) return;
    box.textContent = message;
    box.classList.remove("hidden");
    box.classList.toggle("text-[#ff8a8a]", Boolean(isError));
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => box.classList.add("hidden"), 6000);
  }

  /** ISO-8601 -> "2026-12-01 08:15:32" (zawsze UTC, bez konwersji na czas lokalny przegladarki). */
  function fmtTime(iso) {
    if (!iso || typeof iso !== "string") return "—";
    return iso.replace("T", " ").replace(/\.\d+Z?$/, "").replace(/Z$/, "");
  }

  function fmtNumber(n) {
    return typeof n === "number" ? n.toLocaleString("en-US") : (n ?? "—");
  }

  const LEVEL_BADGE = {
    High: { cls: "badge badge-critical", icon: "▲", label: "High" },
    Medium: { cls: "badge badge-serious", icon: "■", label: "Medium" },
    Low: { cls: "badge badge-warning", icon: "●", label: "Low" },
    Info: { cls: "badge badge-muted", icon: "○", label: "Info" },
  };

  /** Odznaka poziomu ryzyka: kolor + ikona + etykieta (nigdy sam kolor). */
  function levelBadge(level) {
    const b = LEVEL_BADGE[level] || LEVEL_BADGE.Info;
    return el("span", { class: b.cls }, [b.icon, " ", b.label]);
  }

  /** Prosty stronicowany renderer tabeli. */
  function paginate(rows, page, pageSize) {
    const pages = Math.max(1, Math.ceil(rows.length / pageSize));
    const current = Math.min(Math.max(1, page), pages);
    return { pages, current, slice: rows.slice((current - 1) * pageSize, current * pageSize) };
  }

  function renderPager(container, state, onChange) {
    clear(container);
    if (state.pages <= 1) return;
    container.append(
      el("button", { type: "button", disabled: state.current <= 1, onclick: () => onChange(state.current - 1) }, "‹ Prev"),
      el("span", { class: "tabular-nums" }, `Page ${state.current} / ${state.pages}`),
      el("button", { type: "button", disabled: state.current >= state.pages, onclick: () => onChange(state.current + 1) }, "Next ›")
    );
  }

  return { el, clear, api, toast, fmtTime, fmtNumber, levelBadge, paginate, renderPager };
})();
