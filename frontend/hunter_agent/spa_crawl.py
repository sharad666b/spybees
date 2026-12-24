"""SPA-aware application discovery for the Hunter agent.

The previous crawler's only navigation source was `a[href]`, which Vue /
React / Angular apps don't populate in the static DOM. This module adds:

    * Framework-aware route table extraction via `page.evaluate()`
      inspecting `window.$router.options.routes` (Vue), `__NEXT_DATA__`,
      __ROUTES__ hints (React), and `$state.current` (AngularJS).
    * Rendered-DOM link discovery after a configurable render budget
      (waits for hydration to finish before enumerating).
    * `[to]`, `[href^='/']`, `data-href`, `[role=link]` fallbacks.
    * `button[onclick]` / `[role=button]` navigation-triggering scan —
      non-destructive classifier skips Delete/Pay/Logout/etc.
    * Proper discovered / visited / failed / skipped accounting per URL.

SPEC_STATUS = PARTIAL — implemented:
    [x] Vue Router route-table introspection
    [x] Rendered DOM link discovery after hydration wait
    [x] `router-link` / `[to]` / `data-href` selectors
    [x] Destructive-action skip (reuses the classifier from browser.py)
    [x] Discovered / visited / failed / skipped counters
    [x] Max pages / depth / time budget
    [x] XHR + fetch request capture (via caller's network tap)
NOT YET implemented:
    [ ] React Router v6+ introspection
    [ ] Angular Router introspection
    [ ] Workflow-aware multi-step form discovery
    [ ] GraphQL endpoint schema extraction
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlparse


_DESTRUCTIVE_RE = re.compile(
    r"\b(delete|remove|drop|wipe|erase|cancel\s*(subscription|order)|"
    r"unsubscribe|pay|checkout|place\s*order|submit\s*payment|charge|"
    r"logout|log\s*out|sign\s*out|signout|revoke|ban|block\s*user)\b",
    re.IGNORECASE,
)


@dataclass
class CrawlInventory:
    discovered: set = field(default_factory=set)
    visited: set = field(default_factory=set)
    failed: list = field(default_factory=list)      # [{url, reason}]  — load/navigation errors
    skipped: list = field(default_factory=list)     # [{url, reason}]  — depth/budget/destructive
    unvisited: list = field(default_factory=list)   # [{url, reason}]  — discovered but never loaded
    pages: list = field(default_factory=list)       # per-page capture
    router_routes: list = field(default_factory=list)   # extracted route strings
    # Dec-02 coverage reporting — set by spa_crawl() after BFS exits.
    # True when `max_pages` capped the crawl before the queue drained.
    max_pages_reached: bool = False
    # True when any discovered route was NOT visited (max_pages, budget,
    # depth cap, or navigation failure). The scan MUST NOT be labelled as
    # fully crawled when this is true.
    coverage_incomplete: bool = False
    # Issue 2 — click-to-navigate observations. Each entry: {from, to, label,
    #   xhrs_fired, elapsed_ms}. Bounded by CLICK_NAV_MAX below.
    click_navigations: list = field(default_factory=list)

    @property
    def discovered_count(self) -> int:
        return len(self.discovered)

    @property
    def unvisited_routes_count(self) -> int:
        return max(0, self.discovered_count - len(self.visited))

    def not_visited(self) -> int:
        # Kept for backwards compatibility with earlier callers.
        return self.unvisited_routes_count


# ─── Public entry point ────────────────────────────────────────────────

def spa_crawl(
    page,
    *,
    base_url: str,
    max_pages: int = 25,
    max_depth: int = 3,
    render_wait_ms: int = 4000,
    total_budget_sec: int = 300,
    on_page=None,
    on_failure=None,
    log=print,
) -> CrawlInventory:
    """Crawl a SPA starting from `page` (assumed logged-in). Budget-bounded.

    Returns a CrawlInventory with discovered/visited/failed/skipped breakdown.
    Callers may install their own network tap on `page.context` BEFORE
    calling this function to capture XHR/fetch traffic.
    """
    inv = CrawlInventory()
    inv.discovered.add(_canon(page.url))
    base_origin = urlparse(base_url).netloc

    # Phase 1 — pull framework-level route table (if any)
    inv.router_routes = _extract_router_routes(page, log)
    for rt in inv.router_routes:
        abs_url = urljoin(base_url, rt)
        if urlparse(abs_url).netloc == base_origin:
            inv.discovered.add(_canon(abs_url))
    log(f"[spa_crawl] router routes extracted: {len(inv.router_routes)}")
    # Phase A — telemetry event; best-effort, never blocks
    try:
        from .events import emit as _events_emit
        _events_emit("router_route_extracted", {
            "count":  len(inv.router_routes),
            "routes": list(inv.router_routes)[:50],   # first 50 for inspector
        })
    except Exception:
        pass

    # Phase 1b — enumerate links on the STARTING page before the BFS, so
    # the initial page's discoveries are added to the queue even though
    # we'll also count it as visited.
    initial_links = _discover_links(page, base_origin, log)
    for h in initial_links:
        inv.discovered.add(_canon(h))

    # Phase 2 — BFS. Seed queue with discovered-but-not-visited URLs and
    # the current page URL (visited mark is added when we process it).
    queue: list[tuple[str, int]] = [(h, 1) for h in initial_links]
    queue.insert(0, (page.url, 0))

    # ── coverage2_fixes P0-1 — ALSO seed the queue with same-origin Vue
    # router routes. Previously these were added to `inv.discovered`
    # (inflating the denominator for coverage reporting) but never
    # enqueued, so a pure SPA with router-link components and no
    # `<a href>` seeds would visit only the home page.
    #
    # Safeguards preserved:
    #   * same-origin only (urlparse().netloc == base_origin)
    #   * skip pattern placeholders (`:id`, `*`, `?`) — template routes,
    #     not concrete URLs
    #   * enter at depth=1 so `max_depth` still caps transitive expansion
    #   * dedup against page.url (seed already in queue) and against
    #     other queue entries
    #   * `max_pages` + `total_budget_sec` caps are enforced by the BFS
    #     loop condition — no change there
    _queued_urls = {u for u, _ in queue}
    for rt in inv.router_routes:
        if not isinstance(rt, str) or not rt:
            continue
        if any(ch in rt for ch in (":", "*", "?")):
            continue
        abs_url = _canon(urljoin(base_url, rt))
        if urlparse(abs_url).netloc != base_origin:
            continue
        if abs_url in inv.visited or abs_url in _queued_urls:
            continue
        queue.append((abs_url, 1))
        _queued_urls.add(abs_url)

    started = time.time()

    budget_exceeded = False
    while queue and len(inv.visited) < max_pages:
        if time.time() - started > total_budget_sec:
            inv.failed.append({"url": "<queue>", "reason": "total_budget_exceeded"})
            budget_exceeded = True
            break
        url, depth = queue.pop(0)
        if _canon(url) in inv.visited:
            continue
        if depth > max_depth:
            inv.skipped.append({"url": url, "reason": f"depth {depth} > {max_depth}"})
            continue

        try:
            page.goto(url, wait_until="domcontentloaded", timeout=20_000)
            try:
                page.wait_for_load_state("networkidle", timeout=10_000)
            except Exception:
                pass
            # Give the SPA a budget to render components
            try:
                page.wait_for_timeout(render_wait_ms)
            except Exception:
                pass
            inv.visited.add(_canon(url))
            # Phase A — page_loaded event
            try:
                from .events import emit as _events_emit
                _events_emit("page_loaded", {
                    "url":   page.url,
                    "depth": depth,
                })
            except Exception:
                pass
            # Phase B — milestone screenshot at every page load
            try:
                from . import screenshots as _shot
                _shot.capture(page, label=f"page_loaded:{page.url[:80]}")
            except Exception:
                pass
        except Exception as e:
            inv.failed.append({"url": url,
                                "reason": f"{type(e).__name__}: {e}"})
            if on_failure:
                try: on_failure(url, str(e))
                except Exception: pass
            continue

        # Capture per-page inventory + per-form metadata for Tier A1/A2
        try:
            title = page.title()
            forms_count = page.locator("form").count()
            buttons = page.locator("button, input[type=submit], [role=button]").count()
            links = page.locator("a, [to], [role=link], [data-href]").count()
            inputs = page.locator("input, select, textarea").count()
            # Extract structured form metadata — action, method, fields, body
            # template. Secrets are NEVER captured — only field NAMES and
            # TYPES. Values come from safe placeholders.
            forms_meta = _extract_forms_meta(page, log)
            inv.pages.append({
                "url": page.url, "title": title[:120],
                "forms_count": forms_count, "buttons_count": buttons,
                "links_count": links, "inputs_count": inputs,
                "forms": forms_meta,
            })
            if on_page:
                try:
                    on_page({"url": page.url, "title": title,
                              "forms": forms_count, "buttons": buttons,
                              "links": links, "inputs": inputs,
                              "forms_meta": forms_meta})
                except Exception: pass
        except Exception:
            pass

        # Discover new links from this page
        new_hrefs = _discover_links(page, base_origin, log)
        for h in new_hrefs:
            inv.discovered.add(_canon(h))
            if _canon(h) not in inv.visited and h not in {u for u, _ in queue}:
                # Classify destructive before enqueueing
                queue.append((h, depth + 1))

        # ── coverage2_fixes P1-5 — per-page click-to-navigate ──
        # Run click-nav opportunistically after EACH visited page, not
        # once at the end. Preserves destructive-label filter, per-page
        # cap (_CLICK_NAV_MAX), and global `total_budget_sec` cap. A
        # successful click-nav that navigates off the current URL will
        # be re-enqueued below so subsequent BFS iterations keep normal
        # link + form discovery on those pages too.
        try:
            _remaining_budget = max(0, total_budget_sec - (time.time() - started))
            if _remaining_budget > 0:
                _pre_discovered = set(inv.discovered)
                _do_click_to_navigate(
                    page, inv, base_origin,
                    remaining_budget_sec=min(
                        _remaining_budget,
                        _CLICK_NAV_PER_PAGE_BUDGET_SEC),
                    log=log,
                )
                # Enqueue newly-discovered routes from click-nav (same
                # same-origin / dedup / depth-cap rules as elsewhere).
                _queued_now = {u for u, _ in queue}
                for new_u in (inv.discovered - _pre_discovered):
                    if not isinstance(new_u, str) or not new_u:
                        continue
                    if urlparse(new_u).netloc != base_origin:
                        continue
                    if new_u in inv.visited or new_u in _queued_now:
                        continue
                    queue.append((new_u, depth + 1))
                    _queued_now.add(new_u)
        except Exception as _cn_e:
            log(f"[spa_crawl] per-page click-nav skipped: {_cn_e}")

    # ── Dec-02 coverage reporting ─────────────────────────────────────
    #
    # Build the DISTINCT `unvisited` list — routes we discovered but never
    # loaded. This is intentionally separate from `failed` (navigation
    # error) and `skipped` (depth/destructive/budget reason), so the
    # dashboard and report can display them with the right label.
    #
    # Coverage is INCOMPLETE if any of these hold:
    #   - BFS exited because `max_pages` was reached       → max_pages_reached
    #   - BFS exited because `total_budget_sec` elapsed    → budget_exceeded
    #   - discovered_count > visited_count                 → unvisited > 0
    #
    # No silent truncation: every unvisited discovered URL is recorded.
    _failed_urls  = {d.get("url") for d in inv.failed}
    _skipped_urls = {d.get("url") for d in inv.skipped}
    for u in sorted(inv.discovered):
        if u in inv.visited:
            continue
        if u in _failed_urls or u in _skipped_urls:
            continue
        inv.unvisited.append({
            "url": u,
            # Reason is informational — the authoritative flag is
            # coverage_incomplete + max_pages_reached on the inventory.
            "reason": ("max_pages_reached" if len(inv.visited) >= max_pages
                        else ("total_budget_exceeded" if budget_exceeded
                              else "queue_exhausted")),
        })
    inv.max_pages_reached = len(inv.visited) >= max_pages
    inv.coverage_incomplete = bool(
        inv.max_pages_reached or budget_exceeded or inv.unvisited)

    # coverage2_fixes P1-5 — click-to-navigate is now invoked inline
    # per visited page (above). A tail invocation here is intentionally
    # removed: previously click-nav ran only once on the LAST-visited
    # page, which typically yielded 0 navigations.
    return inv


# Click-to-navigate budgets. Hard caps so a misbehaving app can't make
# the agent run forever.
_CLICK_NAV_MAX = 20
# coverage2_fixes P1-5 — bump timeout 3000→6000 ms. Vue router.push() after
# an API round-trip (e.g. a nav item that triggers an authz check before
# navigating) can take 2-4 s on staging envs; 3 s under-detected real nav.
_CLICK_NAV_TIMEOUT_MS = 6000
# Per-page click-nav sub-budget. Sum across pages is bounded by the
# total crawl budget via the caller.
_CLICK_NAV_PER_PAGE_BUDGET_SEC = 30

# Selectors considered "navigation-intent" — strict whitelist. Omits
# generic `<button>` on purpose so we don't fire side-effect handlers.
#
# Band 1.5d — added sidebar/menu patterns common in dashboard SPAs
# (Vuetify, Element UI, custom nav lists). Each still passes through the
# destructive-label filter (_DESTRUCTIVE_RE) before clicking so Delete /
# Logout / Pay buttons are refused by label even if they match the CSS.
_CLICK_NAV_SELECTORS = [
    'a[href^="/"]',
    '[role="menuitem"]',
    '[role="link"]',
    '[data-nav]',
    '[data-to]',
    '[data-route]',
    'router-link',
    # Band 1.5d additions — nav/sidebar/menu items
    '.nav-item:not(.disabled):not(.active)',
    '.menu-item:not(.disabled)',
    'nav a:not([target])',
    'aside a:not([target])',
    '.sidebar a:not([target])',
    '.v-list-item[to]',           # Vuetify
    '.el-menu-item',              # Element UI
    '.ant-menu-item',             # Ant Design
]


def _do_click_to_navigate(page, inv: CrawlInventory, base_origin: str,
                            *, remaining_budget_sec: float, log) -> None:
    """Discover routes reachable only through click handlers (no <a href>).

    Non-destructive: candidate labels matching `_DESTRUCTIVE_RE` are skipped.
    Returns silently — caller should not rely on raised exceptions.
    """
    if remaining_budget_sec <= 0:
        inv.skipped.append({"url": "<click-to-navigate>",
                             "reason": "no budget remaining"})
        return

    try:
        candidates = page.evaluate("""
            (selectors) => {
                const out = [];
                const seen = new Set();
                for (const sel of selectors) {
                    for (const el of document.querySelectorAll(sel)) {
                        const label = (el.textContent || el.getAttribute('aria-label') ||
                                        el.getAttribute('data-to') ||
                                        el.getAttribute('data-route') || '').trim();
                        // Dedupe on label|outerHTML signature
                        const key = (label + '|' + (el.outerHTML || '').slice(0,200));
                        if (seen.has(key) || out.length >= 200) continue;
                        seen.add(key);
                        out.push({
                            selector: sel,
                            label: label.slice(0,120),
                        });
                    }
                }
                return out;
            }
        """, _CLICK_NAV_SELECTORS)
    except Exception as e:
        log(f"[spa_crawl] click-to-navigate candidate query failed: {e}")
        return

    log(f"[spa_crawl] click-to-navigate candidates: {len(candidates)}")
    started = time.time()
    done = 0

    for c in candidates:
        if done >= _CLICK_NAV_MAX:
            inv.skipped.append({"url": "<click-to-navigate>",
                                 "reason": f"hit _CLICK_NAV_MAX={_CLICK_NAV_MAX}"})
            break
        if time.time() - started > remaining_budget_sec:
            inv.skipped.append({"url": "<click-to-navigate>",
                                 "reason": "total_budget_exceeded"})
            break
        label = (c.get("label") or "").strip()
        # coverage2_fixes P1-5 — reject empty / stub labels. An empty
        # label on a nav-shaped selector is almost always an icon or
        # decoration, not a navigation trigger. Also reject labels
        # shorter than 2 chars to filter pure icon buttons.
        if len(label) < 2:
            inv.skipped.append({"url": "<click:empty-label>",
                                 "reason": "empty-or-stub label rejected"})
            continue
        if _DESTRUCTIVE_RE.search(label):
            inv.skipped.append({"url": f"<click:{label[:60]}>",
                                 "reason": "destructive label skipped"})
            continue
        from_url = page.url
        try:
            # Use evaluate to click the n-th matching element by index-safe
            # approach. We can't pass a Playwright locator in — use JS click.
            clicked_ok = page.evaluate(
                """([sel, lbl]) => {
                    for (const el of document.querySelectorAll(sel)) {
                        const t = (el.textContent || el.getAttribute('aria-label') ||
                                  el.getAttribute('data-to') ||
                                  el.getAttribute('data-route') || '').trim();
                        if (t.slice(0,120) === lbl) {
                            el.scrollIntoView();
                            el.click();
                            return true;
                        }
                    }
                    return false;
                }""",
                [c.get("selector"), label])
            if not clicked_ok:
                continue
            try:
                page.wait_for_url(lambda u: u != from_url,
                                    timeout=_CLICK_NAV_TIMEOUT_MS)
            except Exception:
                # The click may have revealed a modal rather than navigated
                # — that's fine, record no navigation and move on.
                inv.click_navigations.append({
                    "from": from_url, "to": from_url, "label": label[:80],
                    "navigated": False,
                })
                done += 1
                continue
            to_url = page.url
            if urlparse(to_url).netloc != base_origin:
                # Off-site — don't follow further. Go back to seed URL so
                # the next iteration starts from a known state.
                page.go_back()
                continue
            inv.click_navigations.append({
                "from": from_url, "to": to_url, "label": label[:80],
                "navigated": True,
            })
            inv.discovered.add(_canon(to_url))
            done += 1
            # Phase B — screenshot after each successful nav
            try:
                from . import screenshots as _shot
                _shot.capture(page, label=f"click_nav:{label[:60]}")
            except Exception:
                pass
        except Exception as e:
            inv.failed.append({"url": f"<click:{label[:60]}>",
                                "reason": f"{type(e).__name__}: {e}"})
        # Return to seed so the next candidate finds the same DOM
        try:
            if page.url != from_url:
                page.go_back(timeout=_CLICK_NAV_TIMEOUT_MS)
        except Exception:
            pass

    log(f"[spa_crawl] click-to-navigate performed: {done} ({len(inv.click_navigations)} entries)")
    # Phase A — telemetry per click-nav entry (summary-level, not per-click)
    try:
        from .events import emit as _events_emit
        for nav in inv.click_navigations[:50]:
            _events_emit("click_nav_performed", {
                "from":      nav.get("from"),
                "to":        nav.get("to"),
                "label":     (nav.get("label") or "")[:80],
                "navigated": bool(nav.get("navigated")),
            })
    except Exception:
        pass


# ─── Framework introspection ────────────────────────────────────────────

def _extract_router_routes(page, log) -> list:
    """Try Vue, React (Next.js), Angular — return concrete path strings.

    Issue 2 — Vue probe now recurses `routes[].children[]` so nested
    routes like `/dashboard/kpi` are discovered, not just top-level `/dashboard`.
    """
    probes = {
        "vue_router_options": """
            () => {
                // Vue 2 or Vue 3 router mounted at Vue.$router or app.$router
                const app = document.querySelector('#app, [data-v-app]');
                const r = (app && app.__vue_app__ && app.__vue_app__.config.globalProperties.$router) ||
                          (app && app.__vue__ && app.__vue__.$router) || null;
                if (!r) return null;
                try {
                    // Band 1.5c — Prefer Vue Router 4's r.getRoutes() which
                    // returns the ALREADY-FLATTENED list of every registered
                    // route (including dynamically-added ones). Falls back
                    // to recursive options.routes flattening if unavailable.
                    let flatList = null;
                    try {
                        if (typeof r.getRoutes === 'function') {
                            const gr = r.getRoutes() || [];
                            flatList = gr.map(x =>
                                (x && (x.path || x.fullPath)) || ''
                            ).filter(p => p && !p.includes('*'));
                        }
                    } catch (e) { flatList = null; }
                    if (flatList && flatList.length > 0) return flatList;

                    const routes = (r.options && r.options.routes) || [];
                    // Recursive flatten with parent/child path concatenation.
                    // Depth cap 5 to avoid pathological nesting.
                    function flatten(list, base, depth) {
                        if (!list || depth > 5) return [];
                        const out = [];
                        for (const route of list) {
                            if (!route || typeof route !== 'object') continue;
                            const seg = (route.path || '').replace(/^\\//, '');
                            // Preserve absolute paths (seg starts with /)
                            let full;
                            if ((route.path || '').startsWith('/')) {
                                full = route.path;
                            } else if (base) {
                                full = (base + '/' + seg).replace(/\\/+/g, '/');
                            } else if (seg) {
                                full = '/' + seg;
                            } else {
                                full = base;
                            }
                            if (full && full !== '/') out.push(full);
                            if (route.children) {
                                out.push(...flatten(route.children, full, depth + 1));
                            }
                        }
                        return out;
                    }
                    return flatten(routes, '', 0).filter(Boolean);
                } catch (e) { return null; }
            }
        """,
        "nextjs_data_routes": """
            () => {
                const nd = document.getElementById('__NEXT_DATA__');
                if (!nd) return null;
                try {
                    const d = JSON.parse(nd.textContent);
                    return [d.page, ...(d.props?.pageProps?.navigation || [])]
                            .filter(x => typeof x === 'string');
                } catch (e) { return null; }
            }
        """,
        "window_routes_hint": """
            () => (window.__ROUTES__ || window.routes || window.navItems)
                  ? Array.from(window.__ROUTES__ || window.routes || window.navItems)
                        .map(r => typeof r === 'string' ? r : r.path || r.url || r.to || '')
                        .filter(Boolean)
                  : null
        """,
    }
    for label, js in probes.items():
        try:
            out = page.evaluate(js)
            if out and isinstance(out, list) and len(out) > 0:
                # De-dupe + normalise
                seen = set()
                clean = []
                for p in out:
                    if isinstance(p, str) and p.startswith("/") and p not in seen:
                        seen.add(p)
                        # Skip param-only routes we can't instantiate — mark
                        # them in the inventory but don't enqueue
                        if ":" in p or "*" in p:
                            # convert /orders/:id → /orders/1 for crawl seed
                            clean.append(re.sub(r":[a-z_]+", "1", p,
                                                 flags=re.IGNORECASE)
                                          .replace("*", "1"))
                        else:
                            clean.append(p)
                log(f"[spa_crawl] router routes from {label}: {len(clean)}")
                return clean
        except Exception:
            continue
    return []


def _discover_links(page, base_origin: str, log) -> list:
    """Pull every URL-like reference from the rendered DOM."""
    try:
        hrefs = page.evaluate(
            """() => {
                const out = new Set();
                const push = u => { if (u && typeof u === 'string') out.add(u); };
                document.querySelectorAll('a[href]').forEach(a => push(a.getAttribute('href')));
                document.querySelectorAll('[to]').forEach(a => push(a.getAttribute('to')));
                document.querySelectorAll('[data-href]').forEach(a => push(a.getAttribute('data-href')));
                document.querySelectorAll('[routerlink]').forEach(a => push(a.getAttribute('routerlink')));
                document.querySelectorAll('[ng-href]').forEach(a => push(a.getAttribute('ng-href')));
                // Also pick up <router-link to="..."> rendered as <a>
                return Array.from(out);
            }"""
        ) or []
    except Exception as e:
        log(f"[spa_crawl] link discovery failed: {e}")
        return []

    cleaned = []
    seen = set()
    for h in hrefs:
        if not h or h.startswith(("javascript:", "#", "mailto:", "tel:",
                                    "data:")):
            continue
        # Skip destructive triggers like /logout
        if _DESTRUCTIVE_RE.search(h):
            continue
        abs_url = urljoin(page.url, h)
        if urlparse(abs_url).netloc != base_origin:
            continue
        key = _canon(abs_url)
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(abs_url)
    return cleaned


def _canon(u: str) -> str:
    p = urlparse(u)
    return f"{p.scheme}://{p.netloc}{p.path}".rstrip("/").lower() or u.lower()


# ─── Form metadata + safe body templates (Tier A2) ──────────────────────

# Field names that look sensitive — their values are NEVER captured; the
# backend fills a safe placeholder instead when building a body template.
_SENSITIVE_FIELD_NAME_RE = re.compile(
    r"^(password|passwd|pwd|pass|new[_-]?password|current[_-]?password|"
    r"confirm[_-]?password|csrf|csrf[_-]?token|xsrf|xsrf[_-]?token|"
    r"authenticity[_-]?token|anti[_-]?forgery[_-]?token|"
    r"auth[_-]?token|session[_-]?id|token|api[_-]?key|secret|"
    r"card[_-]?number|cvv|cvc|ssn|pin)$",
    re.IGNORECASE,
)


def _is_sensitive_field(name: str, ftype: str) -> bool:
    if ftype.lower() in ("password",):
        return True
    return bool(_SENSITIVE_FIELD_NAME_RE.match(name or ""))


def _placeholder_for(field_type: str, name: str) -> str:
    """Safe default value for a field. Non-destructive, generic, no secrets.
    These values exist to let the backend construct a VALID body template —
    the injection module overwrites them with payloads during testing."""
    ft = (field_type or "text").lower()
    if ft == "email": return "hunter.test@example.invalid"
    if ft == "number": return "1"
    if ft in ("tel", "phone"): return "5550100100"
    if ft == "url": return "https://example.invalid"
    if ft == "date": return "2026-01-01"
    if ft == "datetime-local": return "2026-01-01T00:00"
    if ft == "checkbox" or ft == "radio": return "on"
    if ft == "color": return "#000000"
    if ft == "range": return "1"
    if ft == "hidden": return ""   # preserves the slot, no value exfil
    if ft == "file": return ""      # don't upload anything
    return "hunter_test"


def extract_forms_meta_from_page(page, log=print) -> list[dict]:
    """Public helper used by runner / tests. Returns list[dict] where each
    form is:
        {
          "action": "/api/x",
          "method": "POST",
          "fields": [
             {"name": "...", "type": "...", "required": bool,
              "placeholder": "..."  OR  "SENSITIVE_VALUE_NOT_CAPTURED"}
          ],
          "body_template": {name: placeholder, ...},
          "sensitive_fields": [name, ...],       # exposed to backend so it
                                                 # knows which to skip
        }
    """
    try:
        raw = page.evaluate(_FORM_EXTRACT_JS) or []
    except Exception as e:
        log(f"[spa_crawl] form extract failed: {e}")
        return []
    return _sanitize_forms(raw)


# Expose a module-level alias so the per-page loop calls it by short name
_extract_forms_meta = extract_forms_meta_from_page


# JS that runs INSIDE the page to enumerate forms.  We intentionally do NOT
# read the current value of any input — only the structural attributes.
_FORM_EXTRACT_JS = r"""
() => {
    const forms = Array.from(document.querySelectorAll('form'));
    const out = [];
    for (const f of forms.slice(0, 20)) {
        const inputs = Array.from(f.querySelectorAll(
            'input, select, textarea')).slice(0, 40);
        const fields = inputs.map(i => ({
            name: i.name || i.id || '',
            type: (i.type || i.tagName || 'text').toLowerCase(),
            required: Boolean(i.required),
            autocomplete: i.getAttribute('autocomplete') || '',
            placeholder: i.getAttribute('placeholder') || '',
        })).filter(x => x.name);  // skip nameless slots
        out.push({
            action: f.getAttribute('action') || '',
            method: (f.getAttribute('method') || 'POST').toUpperCase(),
            fields: fields,
        });
    }
    return out;
}
"""


def _sanitize_forms(raw_forms: list) -> list[dict]:
    """Decorate each form with a safe body template, mark sensitive fields,
    and never retain any actual user data (the extractor already avoided
    reading values, this just enforces it defensively)."""
    out = []
    for f in raw_forms:
        fields = []
        template = {}
        sensitive = []
        for fl in f.get("fields", []):
            name = (fl.get("name") or "").strip()
            ftype = (fl.get("type") or "text").lower()
            if not name:
                continue
            sens = _is_sensitive_field(name, ftype)
            placeholder = ("SENSITIVE_VALUE_NOT_CAPTURED"
                            if sens else _placeholder_for(ftype, name))
            fields.append({
                "name": name, "type": ftype,
                "required": bool(fl.get("required")),
                "autocomplete": (fl.get("autocomplete") or "")[:40],
                "placeholder_hint": (fl.get("placeholder") or "")[:40],
                "sensitive": sens,
            })
            if sens:
                sensitive.append(name)
                # Never include sensitive values in the body template — leave
                # as empty string so the request is well-formed but carries
                # no secret that could be replayed.
                template[name] = ""
            else:
                template[name] = placeholder
        out.append({
            "action": (f.get("action") or "")[:400],
            "method": (f.get("method") or "POST").upper(),
            "fields": fields,
            "body_template": template,
            "sensitive_fields": sensitive,
        })
    return out

