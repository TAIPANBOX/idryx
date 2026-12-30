// Runs the script of the dashboard as a browser would, over the answers of the
// API, and prints what it drew: the list, then the details of each identity named.
// Input on stdin: {"page": html, "answers": {path: body}, "open": [id, ...]}. A path
// with no answer is a request that failed.
'use strict';
const vm = require('node:vm');
const input = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));

const elements = {};
function element(id) {
  return elements[id] ??= {
    innerHTML: '', textContent: '', style: {}, dataset: {}, isConnected: true,
    classList: { add() {}, remove() {} }, addEventListener() {}, appendChild() {},
  };
}
const context = vm.createContext({
  document: {
    getElementById: element,
    querySelectorAll: () => [],
    createElement: () => element('made'),
  },
  fetch: path => Promise.resolve(input.answers[path] === undefined
    ? { ok: false, status: 503, json: () => Promise.reject(new Error('no JSON')) }
    : { ok: true, status: 200, json: () => Promise.resolve(JSON.parse(input.answers[path])) }),
  console, setTimeout, navigator: {},
});
const script = input.page.match(/<script>([\s\S]*)<\/script>/)[1];
const settle = () => new Promise(done => setTimeout(done, 5));

(async () => {
  vm.runInContext(script, context);
  await settle();
  const details = {};
  for (const id of input.open) {
    context.wanted = id;
    vm.runInContext('selectIdentity(wanted)', context);
    await settle();
    details[id] = element('detail-content').innerHTML;
  }
  process.stdout.write(JSON.stringify({ list: element('identities-list').innerHTML, details }));
})();
