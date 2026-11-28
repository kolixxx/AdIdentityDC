/*
 * AdIdentity dashboard widget (OPNsense 24.7+ modular dashboard).
 *
 * Joins three sources by IP address in the browser:
 *   /api/adidentity/session/list     who holds which address, alias names
 *   /api/adidentity/session/traffic  bytes / connections of open pf states
 *   /api/diagnostics/firewall/log    logged packets, read incrementally by digest
 *
 * Paging, search and the action filter work on data already in the browser;
 * they never trigger extra requests.
 */

const STALE_WARN_SEC = 600;
const STALE_ALERT_SEC = 1800;
const USER_PAGE = 10;
const LOG_PAGE = 15;
const LOG_KEEP = 1000;
const TRAFFIC_EVERY_TICKS = 3;

function esc(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function matchesAll(haystack, query) {
    const words = query.toLowerCase().split(/\s+/).filter(w => w !== '');
    return words.every(w => haystack.includes(w));
}

export default class AdIdentity extends BaseTableWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 10;
        this.tick = 0;
        this.busy = false;
        this.sessions = new Map();
        this.lastPush = null;
        this.sessionError = null;
        this.traffic = {};
        this.trafficError = null;
        this.logDigest = '';
        this.logSeen = new Set();
        this.logRows = [];
        this.logSeq = 0;
        this.logError = null;

        this.userQuery = '';
        this.userPage = 0;
        this.logQuery = '';
        this.logAction = '';
        this.logPage = 0;
        // Rows shown while the user is past page one, so they do not shift under the cursor.
        this.logFrozen = null;
    }

    getGridOptions() {
        return {
            sizeToContent: 650
        };
    }

    getMarkup() {
        const t = this.translations;
        const bar = 'display: flex; align-items: center; gap: 0.5em; padding: 0.25em 0.5em;';
        const $container = $('<div class="adidentity-widget"></div>');
        $container.append('<div id="adidentity-status" style="padding: 0.5em 0.5em 1em 0.5em;"></div>');

        $container.append(`<div style="padding-left: 0.5em;"><b>${t.users}</b></div>`);
        $container.append(`
            <div style="${bar}">
                <input id="adidentity-users-search" type="text" class="form-control input-sm"
                    style="flex: 1; min-width: 8em;" placeholder="${esc(t.usersearch)}">
                <span id="adidentity-users-pager"></span>
            </div>
        `);
        $container.append(this.createTable('adidentity-users', {
            headerPosition: 'top',
            headers: [t.user, t.ip, t.aliases, t.connections, t.traffic, t.logon]
        }));
        $container.append('<div id="adidentity-users-note" style="padding: 0 0.5em;"></div>');

        $container.append(`<div style="padding: 1.5em 0.5em 0 0.5em;"><b>${t.log}</b></div>`);
        $container.append(`
            <div style="${bar}">
                <input id="adidentity-log-search" type="text" class="form-control input-sm"
                    style="flex: 1; min-width: 8em;" placeholder="${esc(t.logsearch)}">
                <select id="adidentity-log-action" class="form-control input-sm" style="width: auto;">
                    <option value="">${esc(t.all)}</option>
                    <option value="block">${esc(t.blocked)}</option>
                    <option value="pass">${esc(t.passed)}</option>
                </select>
                <span id="adidentity-log-pager"></span>
            </div>
        `);
        $container.append('<div id="adidentity-log-new" style="padding: 0 0.5em;"></div>');
        $container.append(this.createTable('adidentity-log', {
            headerPosition: 'top',
            headers: [t.time, t.user, t.source, t.destination, t.rule]
        }));
        $container.append('<div id="adidentity-log-note" style="padding: 0 0.5em;"></div>');
        return $container;
    }

    async onMarkupRendered() {
        $('#adidentity-users-search').on('input', (e) => {
            this.userQuery = String($(e.target).val() || '');
            this.userPage = 0;
            this._renderUsers();
        });
        $('#adidentity-users-pager').on('click', 'button', (e) => {
            this.userPage += Number($(e.currentTarget).data('step')) || 0;
            this._renderUsers();
        });
        $('#adidentity-users').on('click', '.adidentity-user', (e) => {
            const user = String($(e.currentTarget).attr('data-user') || '');
            $('#adidentity-log-search').val(user);
            this.logQuery = user;
            this._toLogTop();
        });

        $('#adidentity-log-search').on('input', (e) => {
            this.logQuery = String($(e.target).val() || '');
            this._toLogTop();
        });
        $('#adidentity-log-action').on('change', (e) => {
            this.logAction = String($(e.target).val() || '');
            this._toLogTop();
        });
        $('#adidentity-log-pager').on('click', 'button', (e) => {
            const page = this.logPage + (Number($(e.currentTarget).data('step')) || 0);
            if (page <= 0) {
                this._toLogTop();
                return;
            }
            if (this.logFrozen === null) {
                this.logFrozen = this.logRows.slice();
            }
            this.logPage = page;
            this._renderLog();
        });
        $('#adidentity-log-new').on('click', 'a', (e) => {
            e.preventDefault();
            this._toLogTop();
        });
    }

    async onWidgetTick() {
        // setInterval does not wait for a slow tick; never run two at once.
        if (this.busy) {
            return;
        }
        this.busy = true;
        try {
            await this._loadSessions();
            if (this.tick % TRAFFIC_EVERY_TICKS === 0) {
                await this._loadTraffic();
            }
            await this._loadLog();
            this.tick++;
            this._render();
        } finally {
            this.busy = false;
        }
    }

    async _loadSessions() {
        try {
            const data = await this.ajaxCall('/api/adidentity/session/list');
            if (!data || data.status !== 'ok') {
                this.sessionError = (data && data.message) ? data.message : this.translations.unavailable;
                return;
            }
            const map = new Map();
            for (const s of (data.sessions || [])) {
                if (s && s.ip) {
                    map.set(String(s.ip), s);
                }
            }
            this.sessions = map;
            this.lastPush = data.last_push_at || null;
            this.sessionError = null;
        } catch (e) {
            this.sessionError = this.translations.unavailable;
        }
    }

    async _loadTraffic() {
        try {
            const data = await this.ajaxCall('/api/adidentity/session/traffic');
            if (data && data.status === 'ok') {
                this.traffic = data.items || {};
                this.trafficError = null;
            } else {
                this.trafficError = (data && data.message) ? data.message : this.translations.unavailable;
            }
        } catch (e) {
            this.trafficError = this.translations.unavailable;
        }
    }

    async _loadLog() {
        const params = this.logDigest ? {limit: 1000, digest: this.logDigest} : {limit: 500};
        let records;
        try {
            records = await this.ajaxCall('/api/diagnostics/firewall/log', params);
            this.logError = null;
        } catch (e) {
            this.logError = this.translations.nolog;
            return;
        }
        if (!Array.isArray(records) || records.length === 0) {
            return;
        }

        // Newest first; the record matching the digest is returned again.
        this.logDigest = records[0].__digest__ || this.logDigest;
        const fresh = [];
        for (const r of records) {
            const digest = r.__digest__;
            if (!digest || this.logSeen.has(digest)) {
                continue;
            }
            this.logSeen.add(digest);
            const owner = this.sessions.get(String(r.src)) || this.sessions.get(String(r.dst));
            if (owner) {
                fresh.push({record: r, owner: owner});
            }
        }
        if (this.logSeen.size > 5000) {
            this.logSeen = new Set(records.map(r => r.__digest__));
        }
        // Sequence numbers count up with time, so the newest row has the highest.
        for (let i = fresh.length - 1; i >= 0; i--) {
            fresh[i].seq = ++this.logSeq;
            fresh[i].text = this._logHaystack(fresh[i]);
        }
        this.logRows = fresh.concat(this.logRows).slice(0, LOG_KEEP);
    }

    _logHaystack({record: r, owner: s}) {
        return [
            s.user, s.domain, (s.aliases || []).join(' '),
            r.src, r.srcport ? `${r.src}:${r.srcport}` : '',
            r.dst, r.dstport ? `${r.dst}:${r.dstport}` : '', r.dstport ? `:${r.dstport}` : '',
            r.protoname, r.interface, r.label, r.action
        ].join(' ').toLowerCase();
    }

    _toLogTop() {
        this.logPage = 0;
        this.logFrozen = null;
        this._renderLog();
    }

    _ageSeconds(iso) {
        const ms = Date.parse(iso);
        return isNaN(ms) ? null : Math.max(0, Math.round((Date.now() - ms) / 1000));
    }

    _formatAge(seconds) {
        const t = this.translations;
        if (seconds === null) {
            return '';
        }
        if (seconds < 60) {
            return `${seconds} ${t.sec}`;
        }
        if (seconds < 3600) {
            return `${Math.floor(seconds / 60)} ${t.min}`;
        }
        return `${Math.floor(seconds / 3600)} ${t.hour} ${Math.floor((seconds % 3600) / 60)} ${t.min}`;
    }

    _userCell(s, clickable = false) {
        const title = `${esc(s.domain)}\\${esc(s.user)}`;
        if (!clickable) {
            return `<span title="${title}">${esc(s.user)}</span>`;
        }
        return `<a href="#" class="adidentity-user" data-user="${esc(s.user)}" title="${title} - ${esc(this.translations.showlog)}"
            onclick="return false;">${esc(s.user)}</a>`;
    }

    _aliasBadges(s) {
        return (s.aliases || [])
            .map(a => `<span class="badge" style="margin: 1px;">${esc(a)}</span>`)
            .join(' ');
    }

    _logTime(r) {
        const ts = String(r.__timestamp__ || '');
        const m = ts.match(/(\d{2}:\d{2}:\d{2})/);
        return esc(m ? m[1] : ts);
    }

    _endpoint(addr, port) {
        return port ? `${esc(addr)}:${esc(port)}` : esc(addr);
    }

    // BaseTableWidget.updateTable inserts every row directly under the header,
    // which reverses the order it was given; rows are placed here in order instead.
    _fillTable(id, rows) {
        const $table = $(`#${id}`);
        const options = this.tables[id].options;
        $table.children('.grid-row').remove();
        for (const row of rows) {
            const $row = $('<div class="grid-row"></div>');
            this.populateRow($row, row, options, id);
            $row.css({opacity: 1, 'background-color': 'initial'});
            $table.append($row);
        }
    }

    _page(total, size, page) {
        const pages = Math.max(1, Math.ceil(total / size));
        const current = Math.min(Math.max(0, page), pages - 1);
        return {pages, current, start: current * size};
    }

    _pager(total, size, current) {
        const t = this.translations;
        if (total <= size) {
            return total > 0 ? `<small class="text-muted">${total}</small>` : '';
        }
        const first = current * size + 1;
        const last = Math.min(total, first + size - 1);
        const atStart = current === 0;
        const atEnd = last >= total;
        return `
            <span style="white-space: nowrap;">
                <button type="button" class="btn btn-default btn-xs" data-step="-1" ${atStart ? 'disabled' : ''}>&lsaquo;</button>
                <small>${first}&ndash;${last} ${esc(t.of)} ${total}</small>
                <button type="button" class="btn btn-default btn-xs" data-step="1" ${atEnd ? 'disabled' : ''}>&rsaquo;</button>
            </span>
        `;
    }

    _renderStatus() {
        const t = this.translations;
        const $status = $('#adidentity-status');
        if (this.sessionError) {
            $status.html(`<i class="fa fa-circle text-danger"></i> ${esc(this.sessionError)}`);
            return;
        }

        const count = this.sessions.size;
        const age = this.lastPush ? this._ageSeconds(this.lastPush) : null;
        let color = 'text-success';
        if (count === 0) {
            color = 'text-muted';
        } else if (age === null || age > STALE_ALERT_SEC) {
            color = 'text-danger';
        } else if (age > STALE_WARN_SEC) {
            color = 'text-warning';
        }
        const pushText = age === null ? t.never : `${this._formatAge(age)} ${t.ago}`;
        $status.html(`
            <i class="fa fa-circle ${color}"></i>
            ${t.sessions}: <b>${count}</b>
            &nbsp;&middot;&nbsp;
            ${t.lastpush}: <b>${esc(pushText)}</b>
        `);
    }

    _renderUsers() {
        const t = this.translations;
        let rows = Array.from(this.sessions.values()).map(s => {
            const tr = this.traffic[String(s.ip)] || {bytes: 0, states: 0};
            return {s: s, bytes: Number(tr.bytes) || 0, states: Number(tr.states) || 0};
        });
        if (this.userQuery.trim() !== '') {
            rows = rows.filter(row => matchesAll(
                [row.s.user, row.s.domain, row.s.ip, (row.s.aliases || []).join(' ')].join(' ').toLowerCase(),
                this.userQuery
            ));
        }
        rows.sort((a, b) => (b.bytes - a.bytes) || String(a.s.user).localeCompare(String(b.s.user)));

        const {current, start} = this._page(rows.length, USER_PAGE, this.userPage);
        this.userPage = current;
        this._fillTable('adidentity-users', rows.slice(start, start + USER_PAGE).map(row => [
            this._userCell(row.s, true),
            esc(row.s.ip),
            this._aliasBadges(row.s),
            String(row.states),
            this._formatBytes(row.bytes) || '0 B',
            esc(this._formatAge(this._ageSeconds(row.s.ts)))
        ]));
        $('#adidentity-users-pager').html(this._pager(rows.length, USER_PAGE, current));

        let note = '';
        if (rows.length === 0) {
            note = this.sessions.size === 0 ? t.nosessions : t.nomatch;
        }
        if (this.trafficError) {
            note += (note ? ' · ' : '') + `${t.notraffic}: ${this.trafficError}`;
        }
        $('#adidentity-users-note').html(note ? `<small class="text-muted">${esc(note)}</small>` : '');
    }

    _filteredLog(rows) {
        const query = this.logQuery.trim();
        return rows.filter(row =>
            (this.logAction === '' || row.record.action === this.logAction) &&
            (query === '' || matchesAll(row.text, query))
        );
    }

    _renderLog() {
        const t = this.translations;
        const source = this.logFrozen !== null ? this.logFrozen : this.logRows;
        const rows = this._filteredLog(source);
        const {current, start} = this._page(rows.length, LOG_PAGE, this.logPage);
        this.logPage = current;

        this._fillTable('adidentity-log', rows.slice(start, start + LOG_PAGE).map(({record: r, owner: s}) => {
            const icon = r.action === 'block'
                ? '<i class="fa fa-minus-circle text-danger"></i>'
                : r.action === 'pass'
                    ? '<i class="fa fa-play text-success"></i>'
                    : '<i class="fa fa-exchange text-info"></i>';
            const rule = r.label ? esc(r.label) : (r.rulenr ? `@${esc(r.rulenr)}` : '');
            return [
                `${icon} ${this._logTime(r)}`,
                this._userCell(s),
                this._endpoint(r.src, r.srcport),
                `${this._endpoint(r.dst, r.dstport)} ${esc(r.protoname || '')}`,
                r.rid ? `<a href="/ui/diagnostics/firewall/log?rid=${encodeURIComponent(r.rid)}" target="_blank">${rule}</a>` : rule
            ];
        }));
        $('#adidentity-log-pager').html(this._pager(rows.length, LOG_PAGE, current));

        let fresh = '';
        if (this.logFrozen !== null) {
            const top = this.logFrozen.length > 0 ? this.logFrozen[0].seq : 0;
            const count = this._filteredLog(this.logRows.filter(row => row.seq > top)).length;
            fresh = `<small><i class="fa fa-pause text-muted"></i> ${esc(t.paused)}`
                + (count > 0 ? ` &middot; ${count} ${esc(t.newrows)}` : '')
                + ` &middot; <a href="#">${esc(t.totop)}</a></small>`;
        }
        $('#adidentity-log-new').html(fresh);

        let note = '';
        if (this.logError) {
            note = this.logError;
        } else if (this.logRows.length === 0) {
            note = t.nologrows;
        } else if (rows.length === 0) {
            note = t.nomatch;
        }
        $('#adidentity-log-note').html(note ? `<small class="text-muted">${esc(note)}</small>` : '');
    }

    _render() {
        this._renderStatus();
        this._renderUsers();
        this._renderLog();
    }
}
