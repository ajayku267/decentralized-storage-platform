// Server-side service boundary: no public operation accepts an account ID.
// Authentication happens before touching storage. The lower-level adapter and
// session issuer must remain private to the trusted server process. The caller
// still encrypts/decrypts the payload with a client-owned key.
export class AuthorizedObjectStore {
  #sessions;
  #store;
  constructor(sessions, store) {
    if (!sessions || typeof sessions.authenticate !== 'function' ||
        !store || typeof store.put !== 'function' || typeof store.get !== 'function' ||
        typeof store.remove !== 'function') {
      throw new TypeError('Session registry and object store required');
    }
    this.#sessions = sessions;
    this.#store = store;
  }
  async put(token, objectId, envelope) {
    const accountId = this.#sessions.authenticate(token);
    return this.#store.put(accountId, objectId, envelope);
  }
  async get(token, objectId) {
    const accountId = this.#sessions.authenticate(token);
    return this.#store.get(accountId, objectId);
  }
  async remove(token, objectId) {
    const accountId = this.#sessions.authenticate(token);
    return this.#store.remove(accountId, objectId);
  }
}
