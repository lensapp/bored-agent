import { createPublicKey, JsonWebKey, KeyObject } from "crypto";
import * as jwt from "jsonwebtoken";
import type { Algorithm } from "jsonwebtoken";
import logger from "./logger";

/**
 * The kid in a token's header, if it is a JWT that names one.
 */
export function kidOf(token: string): string | undefined {
  const kid = jwt.decode(token, { complete: true })?.header?.kid;

  return typeof kid === "string" ? kid : undefined;
}

export type IdpKey = {
  kid?: string;
  key: KeyObject;
  algorithms: Algorithm[];
};

export type FetchIdpKeys = (opts: { refresh: boolean }) => Promise<IdpKey[]>;

export type IdpKeyStoreOptions = {
  fetchKeys?: FetchIdpKeys;
  minRefreshIntervalMs?: number;
  now?: () => number;
};

const asymmetricAlgorithms: Algorithm[] = [
  "RS256", "RS384", "RS512",
  "PS256", "PS384", "PS512",
  "ES256", "ES384", "ES512",
];

const ecCurveAlgorithms: Record<string, Algorithm> = {
  "prime256v1": "ES256",
  "secp384r1": "ES384",
  "secp521r1": "ES512",
};

/**
 * Algorithms a key may verify, derived from the key itself (same rule as Bored's trusted-keys).
 */
export function algorithmsForKey(key: KeyObject): Algorithm[] {
  switch (key.asymmetricKeyType) {
    case "rsa":
      return ["RS256", "RS384", "RS512"];
    case "rsa-pss":
      return ["PS256", "PS384", "PS512"];

    case "ec": {
      const alg = ecCurveAlgorithms[key.asymmetricKeyDetails?.namedCurve ?? ""];

      return alg ? [alg] : [];
    }
    default:
      return [];
  }
}

function toIdpKey(key: KeyObject, kid?: string, alg?: string): IdpKey | undefined {
  if (alg !== undefined) {
    if (!asymmetricAlgorithms.includes(alg as Algorithm)) {
      logger.warn(`[IDP KEYS] ignoring key ${kid ?? "(no kid)"}: unsupported alg ${alg}`);

      return undefined;
    }

    return { kid, key, algorithms: [alg as Algorithm] };
  }

  const algorithms = algorithmsForKey(key);

  if (algorithms.length === 0) {
    logger.warn(`[IDP KEYS] ignoring key ${kid ?? "(no kid)"}: unsupported key type ${key.asymmetricKeyType}`);

    return undefined;
  }

  return { kid, key, algorithms };
}

export function keysFromPem(pem: string): IdpKey[] {
  const key = toIdpKey(createPublicKey(pem));

  return key ? [key] : [];
}

type Jwk = JsonWebKey & { kid?: unknown; alg?: unknown; use?: unknown };

export function keysFromJwks(jwks: unknown): IdpKey[] {
  const entries = (jwks as { keys?: unknown })?.keys;

  if (!Array.isArray(entries)) {
    throw new Error("invalid JWKS: missing keys array");
  }

  const keys: IdpKey[] = [];

  for (const jwk of entries as Jwk[]) {
    const kid = typeof jwk?.kid === "string" ? jwk.kid : undefined;

    if (jwk?.use !== undefined && jwk.use !== "sig") continue;

    try {
      // only the public parts, in case a private member slipped in
      const { d, p, q, dp, dq, qi, ...publicJwk } = jwk;  
      const key = toIdpKey(
        createPublicKey({ key: publicJwk, format: "jwk" }),
        kid,
        typeof jwk.alg === "string" ? jwk.alg : undefined,
      );

      if (key) keys.push(key);
    } catch (error) {
      logger.warn(`[IDP KEYS] ignoring key ${kid ?? "(no kid)"}: %s`, String(error));
    }
  }

  return keys;
}

/**
 * The IDP keys cluster tokens are verified with.
 *
 * Key selection follows Bored (trusted-keys keyFor): a token whose kid is in the set is verified
 * with that key alone; a token without a kid, or with a kid not in the set, with the key that has no kid.
 * A token with an unknown kid that the key without a kid does not verify makes the store re-fetch the
 * key set first (rate-limited), see needsRefresh.
 */
export class IdpKeyStore {
  private keysByKid = new Map<string, IdpKey>();
  private defaultKey?: IdpKey;
  private loaded = false;
  private lastFetchAt?: number;
  private inFlight?: Promise<void>;
  private readonly fetchKeys?: FetchIdpKeys;
  private readonly minRefreshIntervalMs: number;
  private readonly now: () => number;

  constructor(opts: IdpKeyStoreOptions = {}) {
    this.fetchKeys = opts.fetchKeys;
    this.minRefreshIntervalMs = opts.minRefreshIntervalMs ?? 30_000;
    this.now = opts.now ?? (() => Date.now());
  }

  /**
   * A fixed store for a hand-set IDP_PUBLIC_KEY: never re-fetched.
   */
  static fromPem(pem: string): IdpKeyStore {
    const store = new IdpKeyStore();

    try {
      store.setKeys(keysFromPem(pem));
    } catch (error) {
      logger.error("[IDP KEYS] invalid IDP public key: %s", String(error));
    }

    store.loaded = true;

    return store;
  }

  /**
   * True once the store has keys to work with: a fixed store, or a fetching store after load().
   */
  get isReady() {
    return this.loaded;
  }

  get size() {
    return this.keysByKid.size + (this.defaultKey ? 1 : 0);
  }

  async load(): Promise<void> {
    if (!this.fetchKeys) return;

    this.lastFetchAt = this.now();
    this.setKeys(await this.fetchKeys({ refresh: false }));
    this.loaded = true;
  }

  keyFor(kid?: string): IdpKey | undefined {
    if (kid !== undefined) {
      const key = this.keysByKid.get(kid);

      if (key) return key;
    }

    return this.defaultKey;
  }

  /**
   * Whether a token should wait for a re-fetch of the key set before it is verified: its kid is not
   * in the set, and the key without a kid does not verify its signature either. A token that names a
   * key Bored serves without a kid, like lens-cloud-keypair, so never causes a fetch.
   */
  needsRefresh(token: string): boolean {
    const kid = kidOf(token);

    if (kid === undefined || !this.fetchKeys || this.keysByKid.has(kid)) return false;
    if (!this.inFlight && !this.refreshAllowed()) return false;

    return !this.signedByDefaultKey(token);
  }

  /**
   * Re-fetches the key set, at most once per minRefreshIntervalMs; concurrent callers share one fetch.
   * Never rejects: on failure the current keys stay.
   */
  refresh(): Promise<void> {
    if (this.inFlight) return this.inFlight;
    if (!this.fetchKeys || !this.refreshAllowed()) return Promise.resolve();

    this.lastFetchAt = this.now();
    logger.info("[IDP KEYS] unknown kid, re-fetching key set");

    this.inFlight = this.fetchKeys({ refresh: true })
      .then((keys) => {
        this.setKeys(keys);
        this.loaded = true;
      })
      .catch((error) => {
        logger.error("[IDP KEYS] failed to re-fetch key set: %s", String(error));
      })
      .finally(() => {
        this.inFlight = undefined;
      });

    return this.inFlight;
  }

  /**
   * Only the signature: an expired token or one for another audience is still signed by the key,
   * and is rejected when it is verified.
   */
  private signedByDefaultKey(token: string) {
    if (!this.defaultKey) return false;

    try {
      jwt.verify(token, this.defaultKey.key, {
        algorithms: this.defaultKey.algorithms,
        ignoreExpiration: true,
        ignoreNotBefore: true,
      });

      return true;
    } catch {
      return false;
    }
  }

  private refreshAllowed() {
    return this.lastFetchAt === undefined || this.now() - this.lastFetchAt >= this.minRefreshIntervalMs;
  }

  private setKeys(keys: IdpKey[]) {
    if (keys.length === 0) {
      throw new Error("key set has no usable keys");
    }

    const keysByKid = new Map<string, IdpKey>();
    let defaultKey: IdpKey | undefined;

    for (const key of keys) {
      if (key.kid === undefined) {
        if (defaultKey) {
          logger.warn("[IDP KEYS] key set has several keys without kid, using the first");
        } else {
          defaultKey = key;
        }
      } else if (!keysByKid.has(key.kid)) {
        keysByKid.set(key.kid, key);
      }
    }

    this.keysByKid = keysByKid;
    this.defaultKey = defaultKey;
    logger.info(`[IDP KEYS] using ${keys.length} key(s), kids: ${[...keysByKid.keys()].join(", ") || "-"}`);
  }
}
