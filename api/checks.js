// Vercel function: GET /api/checks?domain=...
const handlers = require('../lib/handlers');

module.exports = { GET: handlers.checks };
