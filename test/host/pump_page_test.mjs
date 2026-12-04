/*
 * Regression test for the pump page's confirm buttons.
 *
 * sure() used to live inside the pod panel's <script> IIFE, so the Medtrum
 * and YpsoPump handlers (mfaultSet, mcrash, mnewPatch, ypReboot, ypBonds)
 * threw "ReferenceError: sure is not defined" and did nothing outside the pod
 * panel. This loads pump.html's <script> blocks into a minimal DOM stub,
 * clicks every confirm button once, and checks that none throws and that the
 * question lands in that panel's own message element (pmsg, mmsg, ypMsg).
 *
 *   node pump_page_test.mjs        (or: make -C test/host pump)
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(here, '..', '..', 'main', 'pump.html'), 'utf8');

/* ---- a minimal DOM the page's scripts can run against ------------------ */

function makeElement(tag) {
  return {
    tagName: (tag || 'div').toUpperCase(),
    textContent: '',
    innerHTML: '',
    value: '',
    checked: false,
    hidden: false,
    disabled: false,
    className: '',
    style: {},
    dataset: {},
    children: [],
    firstChild: { textContent: '' },
    appendChild(child) { this.children.push(child); return child; },
    classList: { toggle() {}, add() {}, remove() {} },
    querySelectorAll() { return []; },
    addEventListener() {},
    removeEventListener() {},
  };
}

const byId = new Map();
const getElementById = (id) => {
  let el = byId.get(id);
  if (!el) {
    el = makeElement('div');
    byId.set(id, el);
  }
  return el;
};

const sandbox = {
  document: {
    getElementById,
    createElement: (tag) => makeElement(tag),
    querySelectorAll: () => [],
    activeElement: null,
  },
  fetch: () => Promise.reject(new Error('the test does not fetch')),
  setTimeout: () => 0,
  clearTimeout: () => {},
  setInterval: () => 0,
  clearInterval: () => {},
  confirm: () => false,
  console,
  Date, Math, JSON, Promise, Error, Object, Array, String, Number, Boolean,
  RegExp, Map, Set, isNaN, parseInt, parseFloat,
};

const context = vm.createContext(sandbox);
context.window = context;

/* ---- load every <script> the page has ---------------------------------- */

const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
assert.ok(scripts.length >= 4, `expected several <script> blocks, found ${scripts.length}`);
scripts.forEach((src, i) => vm.runInContext(src, context, { filename: `pump.html<script ${i}>` }));

/* ---- click each confirm button once ------------------------------------ */

const BUTTONS = [
  ['pfaultSet', 'pmsg'],
  ['ptypeSet', 'pmsg'],
  ['pnewPod', 'pmsg'],
  ['mfaultSet', 'mmsg'],
  ['mcrash', 'mmsg'],
  ['mnewPatch', 'mmsg'],
  ['ypReboot', 'ypMsg'],
  ['ypBonds', 'ypMsg'],
];

let threw = 0;
for (const [id, msgId] of BUTTONS) {
  const el = byId.get(id);
  assert.ok(el && typeof el.onclick === 'function', `${id} was not wired by the page scripts`);
  getElementById(msgId).textContent = '';
  context.window.event = { currentTarget: el };
  try {
    await el.onclick();
  } catch (e) {
    threw++;
    console.error(`FAIL ${id}: ${e && e.message ? e.message : e}`);
    continue;
  } finally {
    context.window.event = undefined;
  }
  assert.ok(getElementById(msgId).textContent.length > 0,
    `${id} did not write its question to #${msgId}`);
}

assert.equal(threw, 0, `${threw} confirm button(s) threw`);
console.log(`pump_page_test: ${BUTTONS.length} confirm buttons, no throws`);
