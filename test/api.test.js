const test = require('node:test');
const assert = require('node:assert/strict');
const handlers = require('../lib/handlers');

// Vercel runs a file in api/ as a web handler when it exports GET.
for (const name of ['dns', 'checks', 'rdap', 'whois']) {
  test(`api/${name}.js exports the ${name} handler as GET`, () => {
    assert.equal(require(`../api/${name}`).GET, handlers[name]);
  });
}
