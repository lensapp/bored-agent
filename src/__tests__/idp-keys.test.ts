import { generateKeyPairSync, KeyObject } from "crypto";
import * as jwt from "jsonwebtoken";
import { IdpKey, IdpKeyStore, keysFromJwks, keysFromPem } from "../idp-keys";

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const rsaPss = generateKeyPairSync("rsa-pss", { modulusLength: 2048 });
const ec256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
const ec384 = generateKeyPairSync("ec", { namedCurve: "P-384" });

const jwk = (pair: { publicKey: import("crypto").KeyObject }, extra: Record<string, string> = {}) => ({
  ...pair.publicKey.export({ format: "jwk" }),
  use: "sig",
  ...extra,
});

const token = (
  pair: { privateKey: KeyObject },
  kid: string | undefined,
  algorithm: jwt.Algorithm,
  payload: Record<string, unknown> = {},
) => jwt.sign({ sub: "johndoe", ...payload }, pair.privateKey, { algorithm, ...(kid ? { keyid: kid } : {}) });

describe("keysFromJwks", () => {
  it("reads keys with and without kid, deriving the algorithm from the key", () => {
    const keys = keysFromJwks({
      keys: [
        jwk(rsa, { kid: "join-1" }),
        jwk(ec256, { kid: "cluster-1" }),
        jwk(ec384, { kid: "cluster-2" }),
        jwk(rsa),
      ],
    });

    expect(keys.map((k) => [k.kid, k.algorithms])).toEqual([
      ["join-1", ["RS256", "RS384", "RS512"]],
      ["cluster-1", ["ES256"]],
      ["cluster-2", ["ES384"]],
      [undefined, ["RS256", "RS384", "RS512"]],
    ]);
  });

  it("allows only the explicit alg of a key", () => {
    const [key] = keysFromJwks({ keys: [jwk(rsa, { kid: "a", alg: "PS256" })] });

    expect(key.algorithms).toEqual(["PS256"]);
  });

  it("skips encryption keys, symmetric algs and broken keys", () => {
    const keys = keysFromJwks({
      keys: [
        jwk(rsa, { kid: "enc", use: "enc" }),
        jwk(rsa, { kid: "hs", alg: "HS256" }),
        { kty: "RSA", kid: "broken", n: "x" },
        jwk(rsa, { kid: "ok" }),
      ],
    });

    expect(keys.map((k) => k.kid)).toEqual(["ok"]);
  });

  it("throws without a keys array", () => {
    expect(() => keysFromJwks({})).toThrow();
  });
});

describe("keysFromPem", () => {
  it("derives the algorithm from the key", () => {
    const pem = (pair: { publicKey: import("crypto").KeyObject }) => pair.publicKey.export({ format: "pem", type: "spki" }).toString();

    expect(keysFromPem(pem(rsa))[0].algorithms).toEqual(["RS256", "RS384", "RS512"]);
    expect(keysFromPem(pem(rsaPss))[0].algorithms).toEqual(["PS256", "PS384", "PS512"]);
    expect(keysFromPem(pem(ec256))[0].algorithms).toEqual(["ES256"]);
  });
});

describe("IdpKeyStore", () => {
  const keyA: IdpKey = keysFromJwks({ keys: [jwk(rsa, { kid: "a" })] })[0];
  const keyB: IdpKey = keysFromJwks({ keys: [jwk(ec256, { kid: "b" })] })[0];
  const noKid: IdpKey = keysFromJwks({ keys: [jwk(ec384)] })[0];

  let now: number;
  let fetchKeys: ReturnType<typeof vi.fn>;
  let store: IdpKeyStore;

  beforeEach(async () => {
    now = 1_000_000;
    fetchKeys = vi.fn(async () => [keyA, noKid]);
    store = new IdpKeyStore({ fetchKeys, minRefreshIntervalMs: 30_000, now: () => now });
    await store.load();
  });

  it("selects the key by kid, the no-kid key otherwise", () => {
    expect(store.isReady).toBe(true);
    expect(store.keyFor("a")).toBe(keyA);
    expect(store.keyFor(undefined)).toBe(noKid);
    expect(store.keyFor("unknown")).toBe(noKid);
  });

  it("needs a refresh only for an unknown kid, once per interval", async () => {
    expect(store.needsRefresh(token(rsa, "a", "RS256"))).toBe(false);
    expect(store.needsRefresh(token(ec384, undefined, "ES384"))).toBe(false);
    expect(store.needsRefresh(token(ec256, "b", "ES256"))).toBe(false); // loaded just now

    now += 30_000;
    expect(store.needsRefresh(token(ec256, "b", "ES256"))).toBe(true);

    fetchKeys.mockResolvedValueOnce([keyA, keyB, noKid]);
    await store.refresh();

    expect(store.keyFor("b")).toBe(keyB);
    expect(store.needsRefresh(token(rsa, "c", "RS256"))).toBe(false);
    await store.refresh();
    expect(fetchKeys).toHaveBeenCalledTimes(2);
    expect(fetchKeys).toHaveBeenLastCalledWith({ refresh: true });
  });

  it("needs no refresh for an unknown kid that the no-kid key verifies", () => {
    now += 30_000;

    expect(store.needsRefresh(token(ec384, "join", "ES384"))).toBe(false);
    expect(store.needsRefresh(token(ec384, "join", "ES384", { exp: 1 }))).toBe(false); // only the signature counts
    expect(store.needsRefresh(token(ec256, "join", "ES256"))).toBe(true);
  });

  it("needs no refresh for a token that is not a JWT", () => {
    now += 30_000;

    expect(store.needsRefresh("not-a-jwt")).toBe(false);
  });

  it("shares one fetch between concurrent refreshes", async () => {
    now += 30_000;
    await Promise.all([store.refresh(), store.refresh(), store.refresh()]);

    expect(fetchKeys).toHaveBeenCalledTimes(2);
  });

  it("keeps the current keys when a refresh fails", async () => {
    now += 30_000;
    fetchKeys.mockRejectedValueOnce(new Error("boom"));
    await store.refresh();

    expect(store.keyFor("a")).toBe(keyA);
    expect(store.needsRefresh(token(ec256, "b", "ES256"))).toBe(false); // failed fetches count against the rate limit
  });

  it("does not re-fetch a hand-set key", () => {
    const fixed = IdpKeyStore.fromPem(rsa.publicKey.export({ format: "pem", type: "spki" }).toString());

    expect(fixed.isReady).toBe(true);
    expect(fixed.keyFor("anything")?.algorithms).toEqual(["RS256", "RS384", "RS512"]);
    expect(fixed.needsRefresh(token(ec256, "anything", "ES256"))).toBe(false);
  });

  it("is ready but empty with an invalid hand-set key", () => {
    const fixed = IdpKeyStore.fromPem("this-is-not-valid");

    expect(fixed.isReady).toBe(true);
    expect(fixed.keyFor(undefined)).toBeUndefined();
  });
});
