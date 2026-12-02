// @ts-nocheck -- plain browser JS served as-is by the core
// appletv-page: the paired Apple TVs of this system (appletv-page) and, inside
// the "Gerät hinzufügen" dialog, the search and pairing (appletv-add-page). The
// plugin validates everything again and stays authoritative. DOM is built with
// createElement/textContent only.
const PLUGIN_ID = 'appletv';
const REFRESH_MS = 5000;

// --- texts ---------------------------------------------------------------------
// Inside the sandbox frame of market plugins the page has an opaque origin: it
// cannot fetch /api and cannot submit forms. Texts therefore come from
// window.smarthome.t (the bridge knows the plugin's translations); only
// outside the sandbox the config-schema endpoint is the fallback.

let texts = {};

async function loadTexts() {
  if (window.origin === 'null') return; // sandboxed: no fetch of /api possible
  try {
    const res = await fetch(`/api/v1/admin/plugins/${PLUGIN_ID}/config-schema`, { credentials: 'same-origin' });
    if (!res.ok) return;
    const tr = (await res.json()).translations || {};
    const lang = (document.documentElement.lang || 'de').slice(0, 2);
    texts = { ...(tr.de || {}), ...(tr[lang] || {}) };
  } catch {
    texts = {};
  }
}

/** The text for key, or undefined if neither the bridge nor the fallback knows it. */
function lookup(key) {
  const t = window.smarthome && window.smarthome.t;
  if (typeof t === 'function') {
    const v = t(key);
    if (typeof v === 'string' && v !== '' && v !== key) return v;
  }
  return texts[key];
}

function tr(key, params) {
  let msg = lookup(key);
  if (msg === undefined) msg = key;
  if (params) msg = msg.replace(/\{(\w+)\}/g, (whole, name) => (name in params ? String(params[name]) : whole));
  return msg;
}

const call = (action, payload) => window.smarthome.pluginAction(PLUGIN_ID, action, payload || {});

/** The plugin's own error code ("plugin_wrong_pin" -> "wrong_pin"). */
function errorCode(e) {
  const code = e && e.code ? String(e.code) : '';
  return code.startsWith('plugin_') ? code.slice('plugin_'.length) : code;
}

function errorText(e) {
  const code = errorCode(e);
  const known = code ? lookup(`appletv.err.${code}`) : undefined;
  if (known !== undefined) return known;
  return e && e.message ? e.message : String(e);
}

// --- validation, the same rules as the Go code ----------------------------------

const isIPv4 = (s) => /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(s) && s.split('.').every((p) => Number(p) <= 255 && !/^0\d/.test(p));
const isPIN = (s) => /^[0-9]{4}$/.test(s);

// --- DOM -----------------------------------------------------------------------

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  node.append(...children);
  return node;
}

function button(label, onClick, className = '') {
  const b = el('button', { type: 'button', textContent: label, className });
  b.addEventListener('click', onClick);
  return b;
}

const style = `
  :host { display: block; padding: 1rem; font-family: inherit; }
  h2 { margin: 0 0 .75rem; font-size: 1.25rem; }
  h3 { margin: 1rem 0 .5rem; font-size: 1rem; }

  section { border: 1px solid var(--color-border, #8884); border-radius: .5rem; padding: .75rem; margin-block: .75rem; }
  .row { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
  .meta { color: var(--color-text-muted, #888); font-size: .85rem; }
  .error { color: var(--color-problem, #c00); }
  .ok { color: var(--color-accent, #080); }
  .notice { border: 1px solid var(--color-warn, #b80); border-radius: .5rem; padding: .6rem .75rem; background: color-mix(in srgb, var(--color-warn, #b80) 15%, transparent); }
  .table-wrap { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: .35rem .6rem; border-bottom: 1px solid var(--color-border, #8883); white-space: nowrap; }
  td.actions { display: flex; gap: .5rem; align-items: center; }
  details { margin-block: .75rem; }
  summary { cursor: pointer; font-weight: 600; margin-bottom: .5rem; }
  label.field { display: grid; gap: .35rem; margin-block: .6rem; max-width: 28rem; }
  /* Same look as the app's controls: the theme tokens reach into the shadow DOM. */
  input, select {
    font: inherit; padding: var(--space-2, .5rem) var(--space-3, .75rem); min-height: var(--control-height, 2.5rem); box-sizing: border-box;
    border-radius: var(--radius-m, .625rem); border: 1px solid var(--color-border, #8884);
    background: var(--color-surface-raised, #fff); color: var(--color-text, inherit); max-width: 100%;
  }
  input[aria-invalid="true"] { border-color: var(--color-problem, #c00); }
  input:focus-visible, select:focus-visible { outline: 2px solid var(--color-accent, #0c625c); outline-offset: 1px; }
  button {
    font: inherit; font-weight: 600; cursor: pointer; padding: var(--space-1, .25rem) var(--space-3, .75rem); min-height: 2rem;
    border-radius: var(--radius-m, .625rem); border: 1px solid var(--color-border, #8884);
    background: var(--color-surface-raised, #fff); color: var(--color-text, inherit);
  }
  button:hover:not(:disabled) { border-color: color-mix(in srgb, var(--color-text, #000) 30%, var(--color-border, #8884)); }
  button:focus-visible { outline: 2px solid var(--color-accent, #0c625c); outline-offset: 2px; }
  button:disabled { opacity: .55; cursor: default; }
  button.primary, button.danger { min-height: var(--control-height, 2.5rem); padding-inline: var(--space-4, 1rem); border-color: transparent; }
  button.primary { background: var(--color-accent, #0c625c); color: var(--color-accent-text, #fff); }
  button.danger { background: var(--color-problem, #c0392b); color: #fff; }
`;

/** Entries sorted by name (case-insensitive, natural numbers), then host. */
function sortedByName(list) {
  const collator = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true });
  return [...list].sort((a, b) => collator.compare(a.name, b.name) || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0));
}

function messageNodes(message) {
  if (!message) return [];
  return [el('p', { className: message.kind, role: message.kind === 'error' ? 'alert' : 'status', textContent: message.text })];
}

class AppleTvPage extends HTMLElement {
  data = null; // {devices}
  message = null; // {kind: 'error' | 'ok', text}
  confirmId = null; // device waiting for the removal confirmation

  async connectedCallback() {
    this.attachShadow({ mode: 'open' });
    await loadTexts();
    await this.refresh();
    this.timer = setInterval(() => this.refresh(true), REFRESH_MS);
  }

  disconnectedCallback() {
    clearInterval(this.timer);
  }

  async refresh(quiet = false) {
    try {
      this.data = await call('list');
      if (!quiet) this.message = this.message && this.message.kind === 'ok' ? this.message : null;
    } catch (e) {
      if (!quiet) this.message = { kind: 'error', text: `${tr('appletv.ui.error')}: ${errorText(e)}` };
    }
    this.render();
  }

  render() {
    const parts = [el('style', { textContent: style }), ...messageNodes(this.message)];
    if (this.data) parts.push(this.table(sortedByName(this.data.devices)));
    parts.push(el('p', {}, button(tr('appletv.ui.refresh'), () => this.refresh())));
    this.shadowRoot.replaceChildren(...parts);
  }

  table(list) {
    if (list.length === 0) return el('p', { className: 'meta', textContent: tr('appletv.ui.empty') });
    const th = (k) => el('th', { textContent: tr(k) });
    const rows = list.map((d) => {
      const status = d.online === null ? 'unknown' : d.online ? 'online' : 'offline';
      return el('tr', {}, el('td', { textContent: d.name }), el('td', { textContent: d.model }), el('td', { textContent: `${d.host}:${d.port}` }),
        el('td', { textContent: tr(`appletv.ui.status.${status}`) }), el('td', { className: 'actions' }, ...this.actionsOf(d)));
    });
    return el('div', { className: 'table-wrap' }, el('table', {},
      el('thead', {}, el('tr', {}, th('appletv.ui.col.name'), th('appletv.ui.col.model'), th('appletv.ui.col.host'), th('appletv.ui.col.status'), el('th'))),
      el('tbody', {}, ...rows)));
  }

  actionsOf(d) {
    if (this.confirmId === d.id) {
      return [el('span', { textContent: tr('appletv.ui.remove_confirm', { name: d.name }) }),
        button(tr('appletv.ui.remove_yes'), () => this.remove(d), 'danger'),
        button(tr('appletv.ui.remove_no'), () => { this.confirmId = null; this.render(); })];
    }
    return [button(tr('appletv.ui.remove'), () => { this.confirmId = d.id; this.render(); })];
  }

  async remove(d) {
    this.confirmId = null;
    this.message = null;
    try {
      await call('remove', { id: d.id });
      this.message = { kind: 'ok', text: tr('appletv.ui.removed', { name: d.name }) };
    } catch (e) {
      this.message = { kind: 'error', text: errorText(e) };
    }
    await this.refresh(true);
  }
}

if (!customElements.get('appletv-page')) customElements.define('appletv-page', AppleTvPage);

/**
 * The "Gerät hinzufügen" dialog: Apple TVs found in the network, "Koppeln",
 * the PIN from the TV. No <form>: the sandbox frame does not allow
 * submitting, so buttons and Enter call the handlers directly. The PIN is
 * sent once and not kept.
 */
class AppleTvAddPage extends HTMLElement {
  step = 'search'; // search | list | pin | done
  found = [];
  session = null; // {id, name, device}
  busy = false;
  message = null;
  manualHost = '';
  manualError = '';
  pinValue = '';
  nameValue = '';
  pinError = '';

  async connectedCallback() {
    this.attachShadow({ mode: 'open' });
    await loadTexts();
    this.render();
    await this.scan();
  }

  async scan() {
    this.step = 'search';
    this.busy = true;
    this.render();
    try {
      const res = await call('discover');
      this.found = sortedByName(res.devices || []);
    } catch (e) {
      this.found = [];
      this.message = { kind: 'error', text: errorText(e) };
    }
    this.busy = false;
    this.step = 'list';
    this.render();
  }

  async pair(device) {
    if (this.busy) return;
    this.message = null;
    this.busy = true;
    this.render();
    try {
      const res = await call('pair_start', { host: device.host, port: device.port, name: device.name, model: device.model, mac: device.mac });
      this.session = { id: res.session, device };
      this.nameValue = device.name || '';
      this.pinValue = '';
      this.pinError = '';
      this.step = 'pin';
    } catch (e) {
      this.message = { kind: 'error', text: errorText(e) };
    }
    this.busy = false;
    this.render();
  }

  async pairManual() {
    this.manualError = '';
    const host = this.manualHost.trim();
    if (!isIPv4(host)) {
      this.manualError = tr('appletv.val.host');
      this.render();
      return;
    }
    await this.pair({ host, port: 0, name: '', model: '', mac: '' });
  }

  async finish() {
    if (this.busy || !this.session) return;
    this.pinError = '';
    if (!isPIN(this.pinValue.trim())) {
      this.pinError = tr('appletv.val.pin');
      this.render();
      return;
    }
    if ([...this.nameValue.trim()].length > 64) {
      this.pinError = tr('appletv.val.name_long');
      this.render();
      return;
    }
    this.busy = true;
    this.message = null;
    this.render();
    const id = this.session.id;
    try {
      const res = await call('pair_finish', { session: id, pin: this.pinValue.trim(), name: this.nameValue.trim() });
      this.message = { kind: 'ok', text: tr('appletv.add.success', { name: res.name }) };
      this.session = null;
      this.pinValue = '';
      this.step = 'done';
      this.busy = false;
      this.render();
      return;
    } catch (e) {
      // The Apple TV accepts one PIN attempt per pairing: start over.
      this.message = { kind: 'error', text: errorText(e) };
      this.session = null;
      this.pinValue = '';
    }
    this.busy = false;
    await this.scan();
  }

  async cancel() {
    const id = this.session && this.session.id;
    this.session = null;
    this.pinValue = '';
    this.message = null;
    if (id) {
      try {
        await call('pair_cancel', { session: id });
      } catch {
        // the session expires on its own
      }
    }
    await this.scan();
  }

  input(id, value, onInput, props = {}) {
    const input = el('input', { id, type: 'text', value, autocomplete: 'off', spellcheck: false, disabled: this.busy, ...props });
    input.addEventListener('input', () => onInput(input.value));
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') { ev.preventDefault(); props.onEnter && props.onEnter(); }
    });
    return input;
  }

  render() {
    const parts = [el('style', { textContent: style }), ...messageNodes(this.message)];
    if (this.step === 'search') {
      parts.push(el('p', { className: 'meta', role: 'status', textContent: tr('appletv.add.searching') }));
    } else if (this.step === 'list') {
      parts.push(...this.listNodes());
    } else if (this.step === 'pin') {
      parts.push(...this.pinNodes());
    } else if (this.step === 'done') {
      parts.push(el('div', { className: 'row' }, button(tr('appletv.add.rescan'), () => { this.message = null; this.scan(); })));
    }
    this.shadowRoot.replaceChildren(...parts);
  }

  listNodes() {
    const parts = [el('p', { className: 'meta', textContent: tr('appletv.add.intro') })];
    if (this.found.length === 0) {
      parts.push(el('p', { className: 'notice', role: 'status', textContent: tr('appletv.add.none_found') }));
    } else {
      parts.push(el('h3', { textContent: tr('appletv.add.found') }));
      for (const d of this.found) {
        const action = d.paired
          ? el('span', { className: 'meta', textContent: tr('appletv.add.paired') })
          : button(tr(this.busy ? 'appletv.add.pairing' : 'appletv.add.pair'), () => this.pair(d), 'primary');
        action.disabled = this.busy;
        parts.push(el('section', {}, el('div', { className: 'row' },
          el('strong', { textContent: d.name }), el('span', { className: 'meta', textContent: `${d.model} · ${d.host}` }), action)));
      }
    }
    parts.push(el('div', { className: 'row' }, button(tr('appletv.add.rescan'), () => this.scan())));
    const details = el('details', {},
      el('summary', { textContent: tr('appletv.add.more') }),
      el('p', { className: 'meta', textContent: tr('appletv.add.manual_intro') }),
      el('label', { className: 'field', htmlFor: 'f-host' },
        el('span', { className: 'meta', textContent: tr('appletv.add.host') }),
        this.input('f-host', this.manualHost, (v) => { this.manualHost = v; }, { placeholder: '192.168.1.30', onEnter: () => this.pairManual() }),
        ...(this.manualError ? [el('span', { className: 'error', role: 'alert', textContent: this.manualError })] : [])),
      el('div', { className: 'row' }, button(tr('appletv.add.manual_pair'), () => this.pairManual())));
    details.open = this.manualError !== '';
    parts.push(details);
    return parts;
  }

  pinNodes() {
    const finish = button(tr(this.busy ? 'appletv.add.finishing' : 'appletv.add.finish'), () => this.finish(), 'primary');
    finish.disabled = this.busy;
    const cancel = button(tr('appletv.add.cancel'), () => this.cancel());
    cancel.disabled = this.busy;
    return [
      el('p', { textContent: tr('appletv.add.pin_intro') }),
      el('label', { className: 'field', htmlFor: 'f-pin' },
        el('span', { className: 'meta', textContent: tr('appletv.add.pin') }),
        this.input('f-pin', this.pinValue, (v) => { this.pinValue = v; }, { inputMode: 'numeric', maxLength: 4, onEnter: () => this.finish() }),
        ...(this.pinError ? [el('span', { className: 'error', role: 'alert', textContent: this.pinError })] : [])),
      el('label', { className: 'field', htmlFor: 'f-name' },
        el('span', { className: 'meta', textContent: tr('appletv.add.name') }),
        this.input('f-name', this.nameValue, (v) => { this.nameValue = v; }, { maxLength: 200, onEnter: () => this.finish() })),
      el('div', { className: 'row' }, finish, cancel)
    ];
  }
}

if (!customElements.get('appletv-add-page')) customElements.define('appletv-add-page', AppleTvAddPage);
