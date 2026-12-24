/* Generic client-side search + click-to-sort (+ optional pagination) for any
 * <table>, and search (+ optional pagination) for a card grid.
 * Zero backend dependency — only reorders/hides already-rendered rows/cards,
 * so it can never affect scan data or running jobs.
 *
 * Usage:
 *   wbInitTableSearchSort('myTableId', 'myScopedSearchInputId');
 *   wbInitTableSearchSort('myTableId', 'myScopedSearchInputId', { pageSize: 10 });
 *   wbInitCardSearch('.my-card', 'myScopedSearchInputId');
 *   wbInitCardSearch('.my-card', 'myScopedSearchInputId', { pageSize: 10 });
 *
 * Table markup contract:
 *   - Sortable columns get "↕/↑/↓" automatically on every <th> in the last
 *     header row, unless that <th> has data-no-sort (e.g. an "Actions" column).
 *   - For a column whose visible text isn't the real sort key (badges, dates
 *     with icons, etc), put the raw value in data-sort-value="..." on the <td>.
 *
 * Pagination: when { pageSize: N } is passed, only N matching rows/cards are
 * shown at once, with a Prev/Next + page-number bar auto-inserted right after
 * the table/grid. Re-run wbRefreshPagination(id) (table id, or the selector
 * passed to wbInitCardSearch) after replacing a list's contents via innerHTML
 * so the pager picks up the new item count.
 */
(function () {
  if (window.__wbSearchSortStyleInjected) return;
  window.__wbSearchSortStyleInjected = true;

  var style = document.createElement('style');
  style.textContent =
    '.wb-sortable-th{cursor:pointer;user-select:none;white-space:nowrap;}' +
    '.wb-sortable-th:hover{color:var(--accent,#6366f1);}' +
    '.wb-sortable-th::after{content:"\\2195";opacity:.35;font-size:10px;margin-left:5px;}' +
    '.wb-sortable-th[data-sort-dir="asc"]::after{content:"\\2191";opacity:1;color:var(--accent,#6366f1);}' +
    '.wb-sortable-th[data-sort-dir="desc"]::after{content:"\\2193";opacity:1;color:var(--accent,#6366f1);}' +
    '.wb-pager{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;padding:12px 2px;font-size:12px;color:var(--text-muted,#6b7280);}' +
    '.wb-pager:empty{display:none;padding:0;}' +
    '.wb-pager-btns{display:flex;align-items:center;gap:4px;}' +
    '.wb-pager-btn{min-width:28px;height:28px;padding:0 8px;border-radius:7px;border:1px solid var(--border-color,#e5e7eb);background:var(--card-bg,#fff);color:var(--text-main,#1e1e3a);font-size:12px;font-weight:600;cursor:pointer;}' +
    '.wb-pager-btn:hover:not(:disabled){border-color:var(--accent,#6366f1);color:var(--accent,#6366f1);}' +
    '.wb-pager-btn.active{background:var(--accent,#6366f1);border-color:var(--accent,#6366f1);color:#fff;}' +
    '.wb-pager-btn:disabled{opacity:.4;cursor:not-allowed;}' +
    '.wb-pager-ellipsis{padding:0 2px;opacity:.5;}';
  document.head.appendChild(style);

  var _registry = {};   // key -> refresh function, so callers can force a re-paginate after a data reload

  function pageRange(cur, total) {
    var delta = 2;
    var range = [1, total];
    for (var i = Math.max(2, cur - delta); i <= Math.min(total - 1, cur + delta); i++) range.push(i);
    var uniq = Array.prototype.filter.call(range, function (v, idx) { return range.indexOf(v) === idx; });
    return uniq.sort(function (a, b) { return a - b; });
  }

  function renderPagerBar(pagerEl, page, pages, total, pageSize, onGoto) {
    if (pages <= 1) { pagerEl.innerHTML = ''; return; }
    var start = total === 0 ? 0 : (page - 1) * pageSize + 1;
    var end = Math.min(page * pageSize, total);
    var html = '<span>Showing ' + start + '–' + end + ' of ' + total + '</span><div class="wb-pager-btns">';
    html += '<button type="button" class="wb-pager-btn" data-pg="' + (page - 1) + '" ' + (page === 1 ? 'disabled' : '') + '><i class="bi bi-chevron-left"></i></button>';
    var range = pageRange(page, pages);
    var prev = null;
    range.forEach(function (p) {
      if (prev !== null && p - prev > 1) html += '<span class="wb-pager-ellipsis">…</span>';
      html += '<button type="button" class="wb-pager-btn' + (p === page ? ' active' : '') + '" data-pg="' + p + '">' + p + '</button>';
      prev = p;
    });
    html += '<button type="button" class="wb-pager-btn" data-pg="' + (page + 1) + '" ' + (page === pages ? 'disabled' : '') + '><i class="bi bi-chevron-right"></i></button></div>';
    pagerEl.innerHTML = html;
    Array.prototype.forEach.call(pagerEl.querySelectorAll('[data-pg]'), function (btn) {
      btn.addEventListener('click', function () {
        if (btn.disabled) return;
        onGoto(parseInt(btn.getAttribute('data-pg'), 10));
      });
    });
  }

  window.wbInitTableSearchSort = function (tableId, searchInputId, opts) {
    opts = opts || {};
    var pageSize = opts.pageSize || 0;
    var table = document.getElementById(tableId);
    if (!table || !table.tBodies.length) return;
    var tbody = table.tBodies[0];
    var thead = table.tHead;
    var headerRow = thead ? thead.rows[thead.rows.length - 1] : null;
    var page = 1;
    var pager = null;
    if (pageSize) {
      pager = document.getElementById(tableId + '_wbPager');
      if (!pager) {
        pager = document.createElement('div');
        pager.id = tableId + '_wbPager';
        pager.className = 'wb-pager';
        table.insertAdjacentElement('afterend', pager);
      }
    }

    function getRows() { return Array.prototype.slice.call(tbody.rows); }

    function matchingRows() {
      var input = searchInputId && document.getElementById(searchInputId);
      var q = ((input && input.value) || '').trim().toLowerCase();
      return getRows().filter(function (row) {
        return !q || row.textContent.toLowerCase().indexOf(q) !== -1;
      });
    }

    function render() {
      var matching = matchingRows();
      getRows().forEach(function (r) { r.style.display = 'none'; });
      if (!pageSize) {
        matching.forEach(function (r) { r.style.display = ''; });
        return;
      }
      var pages = Math.max(1, Math.ceil(matching.length / pageSize));
      page = Math.min(Math.max(1, page), pages);
      var start = (page - 1) * pageSize;
      matching.slice(start, start + pageSize).forEach(function (r) { r.style.display = ''; });
      renderPagerBar(pager, page, pages, matching.length, pageSize, function (p) {
        page = p;
        render();
      });
    }

    function cellSortValue(cell) {
      if (!cell) return '';
      var v = cell.getAttribute('data-sort-value');
      return (v !== null ? v : cell.textContent).trim();
    }

    function applySort(colIndex, dir) {
      var rows = getRows();
      var looksNumeric = /^[\s\d.,%$\-]+$/;
      rows.sort(function (a, b) {
        var av = cellSortValue(a.cells[colIndex]);
        var bv = cellSortValue(b.cells[colIndex]);
        var an = parseFloat(av.replace(/[^0-9.\-]/g, ''));
        var bn = parseFloat(bv.replace(/[^0-9.\-]/g, ''));
        var bothNumeric = av !== '' && bv !== '' && !isNaN(an) && !isNaN(bn) &&
          looksNumeric.test(av) && looksNumeric.test(bv);
        var cmp = bothNumeric
          ? (an - bn)
          : av.localeCompare(bv, undefined, { numeric: true, sensitivity: 'base' });
        return cmp * dir;
      });
      rows.forEach(function (r) { tbody.appendChild(r); });
      page = 1;
      render();
    }

    if (headerRow) {
      var state = { col: null, dir: 1 };
      Array.prototype.forEach.call(headerRow.cells, function (th, idx) {
        if (th.hasAttribute('data-no-sort')) return;
        th.classList.add('wb-sortable-th');
        th.addEventListener('click', function () {
          var dir = (state.col === idx && state.dir === 1) ? -1 : 1;
          state = { col: idx, dir: dir };
          Array.prototype.forEach.call(headerRow.cells, function (h) {
            h.removeAttribute('data-sort-dir');
          });
          th.setAttribute('data-sort-dir', dir === 1 ? 'asc' : 'desc');
          applySort(idx, dir);
        });
      });
    }

    if (searchInputId) {
      var input = document.getElementById(searchInputId);
      if (input) input.addEventListener('input', function () { page = 1; render(); });
    }

    render();
    // Preserves the current page across a data refresh (e.g. a live poll) —
    // only search/sort actions (handled above) reset back to page 1.
    _registry['table:' + tableId] = function () { render(); };
  };

  /* Same idea but for a card grid (e.g. Reports / Tool Export pages) instead
   * of a table: hides/shows elements matching cardSelector based on their own
   * text, optionally paginated the same way. */
  window.wbInitCardSearch = function (cardSelector, searchInputId, opts) {
    opts = opts || {};
    var pageSize = opts.pageSize || 0;
    var input = searchInputId ? document.getElementById(searchInputId) : null;
    var container = document.querySelector(cardSelector);
    var pager = null;
    if (pageSize && container) {
      var pagerId = 'wbPager_' + cardSelector.replace(/[^a-zA-Z0-9]/g, '_');
      pager = document.getElementById(pagerId);
      if (!pager) {
        pager = document.createElement('div');
        pager.id = pagerId;
        pager.className = 'wb-pager';
        var parent = container.parentElement || container;
        parent.insertAdjacentElement('afterend', pager);
      }
    }
    var page = 1;

    function getCards() { return Array.prototype.slice.call(document.querySelectorAll(cardSelector)); }

    function matchingCards() {
      var q = ((input && input.value) || '').trim().toLowerCase();
      return getCards().filter(function (card) {
        return !q || card.textContent.toLowerCase().indexOf(q) !== -1;
      });
    }

    function render() {
      var matching = matchingCards();
      getCards().forEach(function (c) { c.style.display = 'none'; });
      if (!pageSize) {
        matching.forEach(function (c) { c.style.display = ''; });
        return;
      }
      if (!pager) return;
      var pages = Math.max(1, Math.ceil(matching.length / pageSize));
      page = Math.min(Math.max(1, page), pages);
      var start = (page - 1) * pageSize;
      matching.slice(start, start + pageSize).forEach(function (c) { c.style.display = ''; });
      renderPagerBar(pager, page, pages, matching.length, pageSize, function (p) {
        page = p;
        render();
      });
    }

    if (input) input.addEventListener('input', function () { page = 1; render(); });
    render();
    _registry['card:' + cardSelector] = function () { render(); };
  };

  /* Call after replacing a paginated list's DOM contents (e.g. a fresh
   * innerHTML render) so the pager re-counts the new items. */
  window.wbRefreshPagination = function (idOrSelector) {
    var fn = _registry['table:' + idOrSelector] || _registry['card:' + idOrSelector];
    if (fn) fn();
  };
})();
