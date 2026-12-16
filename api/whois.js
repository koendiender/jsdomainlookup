// Vercel function: GET /api/whois?domain=...
const handlers = require('../lib/handlers');

module.exports = { GET: handlers.whois };
