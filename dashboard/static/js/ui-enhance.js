/* ============================================================================
   UI ENHANCEMENT LAYER  —  interactions
   Loaded after app.js. Purely additive: hooks into existing globals without
   modifying the base behaviour. Safe if a hook target is missing.
   ============================================================================ */
(function () {
    'use strict';

    const $  = (s, r = document) => r.querySelector(s);
    const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
    const ready = (fn) =>
        document.readyState === 'loading'
            ? document.addEventListener('DOMContentLoaded', fn)
            : fn();

    /* ─── Toasts ─────────────────────────────────────────────────────────── */
    const toastHost = document.createElement('div');
    toastHost.className = 'uix-toasts';
    const ICONS = { success: '✓', error: '✕', warn: '⚠', info: '›' };
    function toast(msg, type = 'info', ms = 3800) {
        const t = document.createElement('div');
        t.className = 'uix-toast ' + type;
        t.innerHTML = `<span class="ut-ico">${ICONS[type] || ICONS.info}</span><span>${msg}</span>`;
        toastHost.appendChild(t);
        setTimeout(() => {
            t.classList.add('hide');
            t.addEventListener('animationend', () => t.remove());
        }, ms);
    }
    window.uixToast = toast;

    /* ─── Command history (per input, persisted) ─────────────────────────── */
    const HKEY = 'uix.cmdhist.';
    const hist = {};         // id -> array
    const hidx = {};         // id -> navigation pointer
    function loadHist(id) {
        if (hist[id]) return hist[id];
        try { hist[id] = JSON.parse(localStorage.getItem(HKEY + id) || '[]'); }
        catch { hist[id] = []; }
        return hist[id];
    }
    function pushHist(id, cmd) {
        cmd = (cmd || '').trim();
        if (!cmd) return;
        const h = loadHist(id);
        if (h[h.length - 1] !== cmd) h.push(cmd);
        while (h.length > 100) h.shift();
        hidx[id] = h.length;
        try { localStorage.setItem(HKEY + id, JSON.stringify(h)); } catch {}
    }

    function wireHistoryNav(input) {
        if (!input) return;
        const id = input.id;
        loadHist(id);
        hidx[id] = hist[id].length;
        input.addEventListener('keydown', (e) => {
            if (input.type === 'password') return;         // never navigate over a password prompt
            const h = hist[id];
            if (e.key === 'ArrowUp') {
                if (!h.length) return;
                e.preventDefault();
                hidx[id] = Math.max(0, hidx[id] - 1);
                input.value = h[hidx[id]] || '';
                input.setSelectionRange(input.value.length, input.value.length);
            } else if (e.key === 'ArrowDown') {
                if (!h.length) return;
                e.preventDefault();
                hidx[id] = Math.min(h.length, hidx[id] + 1);
                input.value = h[hidx[id]] || '';
            }
        });
    }

    // Record commands by wrapping the existing exec functions (keeps base intact).
    function wrapExec(name, inputId) {
        const orig = window[name];
        if (typeof orig !== 'function') return;
        window[name] = function () {
            const input = document.getElementById(inputId);
            if (input && input.type !== 'password') pushHist(inputId, input.value);
            return orig.apply(this, arguments);
        };
    }

    /* ─── History popover (⌄ button next to the command bar) ─────────────── */
    let openPop = null;
    function closePop() { if (openPop) { openPop.remove(); openPop = null; } }
    function toggleHistPop(btn) {
        if (openPop) { closePop(); return; }
        const id = btn.getAttribute('data-cmd-history');
        const input = document.getElementById(id);
        const bar = btn.closest('.cmd-bar');
        const h = loadHist(id).slice().reverse();
        const pop = document.createElement('div');
        pop.className = 'cmd-history-pop';
        if (!h.length) {
            pop.innerHTML = '<div class="ch-empty">No command history yet</div>';
        } else {
            h.forEach((cmd, i) => {
                const it = document.createElement('div');
                it.className = 'cmd-history-item';
                it.innerHTML = `<span class="ch-idx">${h.length - i}</span><span>${cmd.replace(/</g, '&lt;')}</span>`;
                it.onclick = () => { input.value = cmd; closePop(); input.focus(); };
                pop.appendChild(it);
            });
        }
        bar.appendChild(pop);
        openPop = pop;
    }
    document.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-cmd-history]');
        if (btn) { e.stopPropagation(); toggleHistPop(btn); return; }
        if (openPop && !e.target.closest('.cmd-history-pop')) closePop();
    });

    /* ─── Terminal toolbars + autoscroll lock ────────────────────────────── */
    const CLEARERS = {
        'terminal-output': 'termClear',
        'kubectl-output':  'kubectlClear',
        'playbook-output': 'playbookClear',
    };
    function buildTerminalTools(term) {
        const container = term.closest('.terminal-container.tab-content');
        if (!container || container.querySelector('.term-toolbar')) return;

        const bar = document.createElement('div');
        bar.className = 'term-toolbar';
        const mk = (label, title, fn, cls = '') => {
            const b = document.createElement('button');
            b.className = 'term-tool-btn ' + cls;
            b.innerHTML = label; b.title = title;
            b.onclick = (ev) => { ev.stopPropagation(); fn(b); };
            return b;
        };
        bar.appendChild(mk('⧉ Copy', 'Copy output', () => {
            navigator.clipboard.writeText(term.textContent || '')
                .then(() => toast('Output copied', 'success'))
                .catch(() => toast('Copy failed', 'error'));
        }));
        bar.appendChild(mk('⌫ Clear', 'Clear output', () => {
            const fn = window[CLEARERS[term.id]];
            if (typeof fn === 'function') fn(); else term.textContent = '';
        }));
        bar.appendChild(mk('↩ Wrap', 'Toggle line wrap', (b) => {
            term.classList.toggle('wrap-off');
            b.classList.toggle('on', !term.classList.contains('wrap-off'));
        }, 'on'));
        bar.appendChild(mk('⤓ Bottom', 'Scroll to latest', () => {
            term.scrollTop = term.scrollHeight;
        }));
        container.appendChild(bar);

        // jump-to-latest pill + autoscroll stickiness
        const jump = document.createElement('button');
        jump.className = 'term-jump';
        jump.textContent = '↓ Jump to latest';
        jump.onclick = () => { term.scrollTop = term.scrollHeight; };
        container.appendChild(jump);

        const nearBottom = () => term.scrollHeight - term.scrollTop - term.clientHeight < 48;
        let stick = true;
        term.addEventListener('scroll', () => {
            stick = nearBottom();
            jump.classList.toggle('show', !stick);
        });
        // app.js pins to bottom on every poll; when the user scrolled up we undo it.
        let saved = 0;
        term.addEventListener('scroll', () => { if (!stick) saved = term.scrollTop; });
        new MutationObserver(() => {
            if (stick) { term.scrollTop = term.scrollHeight; jump.classList.remove('show'); }
            else { term.scrollTop = saved; jump.classList.add('show'); }
        }).observe(term, { childList: true, characterData: true, subtree: true });
    }

    /* ─── Task state dot + completion toasts ─────────────────────────────── */
    function wireTaskState() {
        const statusEl = $('#current-task-status');
        const nameEl = $('#current-task-name');
        const dot = $('#task-state-dot');
        if (!statusEl || !dot) return;
        let prev = '';
        const sync = () => {
            const s = (statusEl.textContent || '').trim().toLowerCase();
            dot.classList.remove('running', 'success', 'error');
            if (s.includes('run') || s.includes('ing')) dot.classList.add('running');
            else if (s === 'success') dot.classList.add('success');
            else if (s === 'error') dot.classList.add('error');
            if (s !== prev && (s === 'success' || s === 'error')) {
                const name = (nameEl && nameEl.textContent) || 'Task';
                toast(`${name} — ${s === 'success' ? 'completed' : 'failed'}`,
                      s === 'success' ? 'success' : 'error');
            }
            prev = s;
        };
        new MutationObserver(sync).observe(statusEl, { childList: true, characterData: true, subtree: true });
        sync();
    }

    /* ─── Command palette (Ctrl/Cmd+K) ───────────────────────────────────── */
    const overlay = document.createElement('div');
    overlay.className = 'uix-overlay';
    overlay.innerHTML =
        '<div class="uix-palette">' +
        '<input class="uix-palette-input" type="text" placeholder="Jump to a tab or run an action…  (Esc to close)">' +
        '<div class="uix-palette-list"></div></div>';
    const palInput = $('.uix-palette-input', overlay);
    const palList = $('.uix-palette-list', overlay);
    let palItems = [], palActive = 0;

    function collectActions() {
        const acts = [];
        $$('.tab-bar .tab').forEach((tab) => {
            const label = (tab.querySelector('.tab-label') || tab).textContent.trim();
            const group = tab.closest('.tab-group');
            const sub = group ? group.getAttribute('data-group') : 'tab';
            const id = tab.getAttribute('data-tab');
            acts.push({ group: 'Tabs', ico: (tab.querySelector('.tab-ico') || {}).textContent || '▸',
                        label, sub, run: () => window.openTab && window.openTab(id) });
        });
        const A = (cond, label, ico, fn, sub = 'Action') =>
            { if (cond) acts.push({ group: 'Actions', label, ico, sub, run: fn }); };
        A(window.runFullDemo, 'Run Full Demo', '▶', () => window.runFullDemo());
        A(window.stopDemo, 'Stop Demo', '■', () => window.stopDemo());
        A(window.connectCluster, 'Connect to Cluster', '☸', () => window.connectCluster());
        A(window.downloadKubeconfig, 'Download kubeconfig', '⤓', () => window.downloadKubeconfig());
        A(window.testAwsCredentials, 'Test AWS Credentials', '☁', () => window.testAwsCredentials());
        A(window.socRefresh, 'Refresh SOC Alerts', '🚨', () => { window.openTab && window.openTab('soc'); window.socRefresh(); });
        A(window.refreshToolboxStatus, 'Refresh Toolbox', '🔧', () => { window.refreshToolboxStatus(); window.refreshToolboxVersions && window.refreshToolboxVersions(); });
        A(window.cycleTheme, 'Toggle Theme', '◐', () => window.cycleTheme());
        acts.push({ group: 'Actions', label: 'Keyboard Shortcuts', ico: '⌘', sub: '?', run: openShortcuts });
        return acts;
    }

    function renderPalette(filter = '') {
        const f = filter.toLowerCase();
        const all = collectActions().filter(a => a.label.toLowerCase().includes(f));
        palItems = all; palActive = 0;
        palList.innerHTML = '';
        if (!all.length) { palList.innerHTML = '<div class="uix-pal-empty">No matches</div>'; return; }
        let lastGroup = null;
        all.forEach((a, i) => {
            if (a.group !== lastGroup) {
                const g = document.createElement('div');
                g.className = 'uix-pal-group'; g.textContent = a.group;
                palList.appendChild(g); lastGroup = a.group;
            }
            const it = document.createElement('div');
            it.className = 'uix-pal-item' + (i === 0 ? ' active' : '');
            it.dataset.idx = i;
            it.innerHTML = `<span class="pi-ico">${a.ico}</span><span>${a.label}</span><span class="pi-sub">${a.sub || ''}</span>`;
            it.onclick = () => runPal(i);
            palList.appendChild(it);
        });
    }
    function highlight() {
        $$('.uix-pal-item', palList).forEach(el =>
            el.classList.toggle('active', +el.dataset.idx === palActive));
        const act = $(`.uix-pal-item[data-idx="${palActive}"]`, palList);
        if (act) act.scrollIntoView({ block: 'nearest' });
    }
    function runPal(i) { const a = palItems[i]; closePalette(); if (a && a.run) a.run(); }
    function openPalette() { overlay.classList.add('open'); palInput.value = ''; renderPalette(''); setTimeout(() => palInput.focus(), 10); }
    function closePalette() { overlay.classList.remove('open'); }
    palInput.addEventListener('input', () => renderPalette(palInput.value));
    palInput.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowDown') { e.preventDefault(); palActive = Math.min(palItems.length - 1, palActive + 1); highlight(); }
        else if (e.key === 'ArrowUp') { e.preventDefault(); palActive = Math.max(0, palActive - 1); highlight(); }
        else if (e.key === 'Enter') { e.preventDefault(); runPal(palActive); }
    });
    overlay.addEventListener('click', (e) => { if (e.target === overlay) closePalette(); });

    /* ─── Shortcuts help modal ───────────────────────────────────────────── */
    const scOverlay = document.createElement('div');
    scOverlay.className = 'uix-overlay';
    scOverlay.innerHTML =
        '<div class="uix-palette">' +
        '<div class="uix-modal-title">⌨ Keyboard Shortcuts</div>' +
        '<div class="uix-shortcuts-grid">' +
        row('Command palette', 'Ctrl / ⌘ + K') +
        row('Switch tab 1–9', 'Alt + 1…9') +
        row('Focus command bar', '/') +
        row('Clear terminal', 'Ctrl + L') +
        row('Command history', '↑ / ↓') +
        row('Toggle theme', 'Shift + T') +
        row('This help', '?') +
        row('Close / cancel', 'Esc') +
        '</div></div>';
    function row(label, keys) {
        return `<div class="uix-sc-row"><span>${label}</span><kbd class="uix-kbd">${keys}</kbd></div>`;
    }
    function openShortcuts() { scOverlay.classList.add('open'); }
    function closeShortcuts() { scOverlay.classList.remove('open'); }
    scOverlay.addEventListener('click', (e) => { if (e.target === scOverlay) closeShortcuts(); });

    /* ─── Global keyboard shortcuts ──────────────────────────────────────── */
    function activeConsoleInput() {
        if ($('#tab-terminal.active')) return $('#shell-input');
        if ($('#tab-kubectl.active')) return $('#kubectl-input');
        return null;
    }
    function activeTerminal() {
        const c = $('.terminal-container.tab-content.active');
        return c ? c.querySelector('.terminal') : null;
    }
    document.addEventListener('keydown', (e) => {
        const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target.tagName || '')) ||
                       e.target.isContentEditable;
        const mod = e.ctrlKey || e.metaKey;

        if (mod && e.key.toLowerCase() === 'k') { e.preventDefault(); overlay.classList.contains('open') ? closePalette() : openPalette(); return; }
        if (e.key === 'Escape') { closePalette(); closeShortcuts(); closePop(); return; }
        if (mod && e.key.toLowerCase() === 'l') {
            const t = activeTerminal();
            if (t) { e.preventDefault(); const fn = window[CLEARERS[t.id]]; if (typeof fn === 'function') fn(); else t.textContent = ''; }
            return;
        }
        if (typing) return;   // remaining shortcuts only when not typing

        if (e.altKey && /^[1-9]$/.test(e.key)) {
            const tabs = $$('.tab-bar .tab');
            const t = tabs[+e.key - 1];
            if (t) { e.preventDefault(); t.click(); }
            return;
        }
        if (e.key === '/') { const i = activeConsoleInput(); if (i) { e.preventDefault(); i.focus(); } return; }
        if (e.key === '?') { openShortcuts(); return; }
        if (e.shiftKey && e.key.toLowerCase() === 't' && window.cycleTheme) { window.cycleTheme(); return; }
    });

    /* ─── Help FAB ───────────────────────────────────────────────────────── */
    const fab = document.createElement('button');
    fab.className = 'uix-help-fab';
    fab.textContent = '?';
    fab.title = 'Keyboard shortcuts (?)';
    fab.onclick = openShortcuts;

    /* ─── Auto-scroll active tab into view on switch ─────────────────────── */
    function wireTabAutoScroll() {
        const orig = window.switchTab;
        if (typeof orig !== 'function') return;
        window.switchTab = function (id) {
            const r = orig.apply(this, arguments);
            const t = $(`.tab[data-tab="${id}"]`);
            if (t) t.scrollIntoView({ inline: 'center', block: 'nearest', behavior: 'smooth' });
            return r;
        };
    }

    /* ─── Init ───────────────────────────────────────────────────────────── */
    ready(() => {
        document.body.appendChild(toastHost);
        document.body.appendChild(overlay);
        document.body.appendChild(scOverlay);
        document.body.appendChild(fab);

        wrapExec('shellExec', 'shell-input');
        wrapExec('kubectlExec', 'kubectl-input');
        wireHistoryNav($('#shell-input'));
        wireHistoryNav($('#kubectl-input'));
        wireTabAutoScroll();
        wireTaskState();
        $$('.terminal').forEach(buildTerminalTools);

        // Observe late-rendered terminals (defensive; most exist at load).
        new MutationObserver((muts) => {
            muts.forEach(m => m.addedNodes && m.addedNodes.forEach(n => {
                if (n.nodeType === 1) {
                    if (n.classList && n.classList.contains('terminal')) buildTerminalTools(n);
                    n.querySelectorAll && $$('.terminal', n).forEach(buildTerminalTools);
                }
            }));
        }).observe(document.body, { childList: true, subtree: true });

        console.log('%c UIX enhancements loaded ', 'background:#ef4444;color:#fff;border-radius:3px;');
    });
})();
