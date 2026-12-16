// A small size-bounded cache with per-entry expiry.
//
// Entries are kept in a Map, whose iteration order is insertion order; a hit
// re-inserts the key so the first key is always the least recently used one.
// When the cache is full the oldest entry is evicted, so memory stays bounded
// no matter how many distinct domains a long-lived instance sees.

class TtlCache {
  constructor(maxEntries, clock = Date.now) {
    if (!(maxEntries > 0)) throw new Error('maxEntries must be positive');
    this.maxEntries = maxEntries;
    this.clock = clock;
    this.map = new Map();
  }

  get size() {
    return this.map.size;
  }

  // Return the stored value, or undefined if missing or expired.
  get(key) {
    const entry = this.map.get(key);
    if (!entry) return undefined;
    if (entry.expires <= this.clock()) {
      this.map.delete(key);
      return undefined;
    }
    // Refresh recency.
    this.map.delete(key);
    this.map.set(key, entry);
    return entry.value;
  }

  set(key, value, ttlMs) {
    this.map.delete(key);
    this.map.set(key, { value, expires: this.clock() + ttlMs });
    while (this.map.size > this.maxEntries) {
      this.map.delete(this.map.keys().next().value);
    }
  }

  delete(key) {
    this.map.delete(key);
  }

  clear() {
    this.map.clear();
  }
}

module.exports = { TtlCache };
