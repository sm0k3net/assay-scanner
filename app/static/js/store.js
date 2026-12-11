/* Tiny TTL store for cross-view caching of read-only data. */

const entries = new Map();

export const store = {
  get(key, maxAge = 30000) {
    const hit = entries.get(key);
    if (!hit) return undefined;
    if (maxAge >= 0 && Date.now() - hit.at > maxAge) {
      entries.delete(key);
      return undefined;
    }
    return hit.value;
  },

  set(key, value) {
    entries.set(key, { value, at: Date.now() });
    return value;
  },

  async load(key, loader, maxAge = 30000) {
    const cached = this.get(key, maxAge);
    if (cached !== undefined) return cached;
    const value = await loader();
    this.set(key, value);
    return value;
  },

  invalidate(prefix = "") {
    if (!prefix) { entries.clear(); return; }
    for (const key of [...entries.keys()]) {
      if (key.startsWith(prefix)) entries.delete(key);
    }
  },
};
