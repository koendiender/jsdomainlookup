// Vercel function: GET /api/rdap?domain=...
const handlers = require('../lib/handlers');

module.exports = { GET: handlers.rdap };
