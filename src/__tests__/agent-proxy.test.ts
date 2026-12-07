import { Agents } from "got/dist/source";
import { HttpsProxyAgent } from "https-proxy-agent";
import { AgentProxy } from "../agent-proxy";
import { PassThrough } from "stream";
import { Stream } from "bored-mplex";
import { ServiceAccountTokenProvider } from "../service-account-token";
import { generateKeyPairSync, KeyObject } from "crypto";
import * as jwt from "jsonwebtoken";

describe("AgentProxy", () => {
  const OLD_ENV = process.env;
  const serviceAccountTokenProviderMock = {
    getSaToken: () => "service-account-token"
  } as ServiceAccountTokenProvider;
  let agent: AgentProxy;
  let connect: any;

  beforeEach(() => {
    vi.resetModules();
    connect = vi.fn((_opts: any, callback: () => void) => {
      process.nextTick(() => {
        callback();
      });

      return new PassThrough();
    });
    process.env = { ...OLD_ENV };
    agent = new AgentProxy({
      boredServer: "https://bored.acme.org",
      boredToken: "foo.bar.baz",
      idpPublicKey: "this-is-not-valid"
    },
    serviceAccountTokenProviderMock,
    { 
      tlsConnect: connect,
      fileExists: vi.fn(() => false),
      readFile: vi.fn(),
    });
  });

  afterEach(() => {
    process.env = OLD_ENV;
  });

  describe("buildWebSocketOptions", () => {
    it("returns correct defaults", () => {
      expect(agent.buildWebSocketOptions()).toEqual({
        headers: {
          "Authorization": "Bearer foo.bar.baz",
          "X-BoreD-PublicKey": ""
        }
      });
    });

    it("sets agent if HTTPS_PROXY is set", () => {
      process.env.HTTPS_PROXY = "http://proxy.acme.org:8080";

      expect(agent.buildWebSocketOptions().agent).toBeInstanceOf(HttpsProxyAgent);
    });
  });

  describe("buildGotOptions", () => {
    it("returns correct defaults", () => {
      expect(agent.buildGotOptions()).toEqual({
        retry: {
          limit: 6
        }
      });
    });

    it("sets agent.https if HTTPS_PROXY is set", () => {
      process.env.HTTPS_PROXY = "http://proxy.acme.org:8080";

      expect(agent.buildGotOptions().agent).toBeDefined();
      expect((agent.buildGotOptions().agent as Agents).https).toBeInstanceOf(HttpsProxyAgent);
    });
  });

  describe("handleDefaultRequestStream", () => {
    it("opens TLS socket with correct options", () => {
      const stream = new Stream(1, {} as any);

      agent.handleDefaultRequestStream(stream);

      expect(connect).toHaveBeenCalledWith(expect.objectContaining({
        host: "kubernetes.default.svc",
        port: 443,
        timeout: 1800000,
      }), expect.any(Function));
    });

    describe("given CA file exists", () => {
      beforeEach(() => {
        agent = new AgentProxy({
          boredServer: "https://bored.acme.org",
          boredToken: "foo.bar.baz",
          idpPublicKey: "this-is-not-valid"
        },
        serviceAccountTokenProviderMock,
        { 
          tlsConnect: connect,
          fileExists: vi.fn(() => true),
          readFile: vi.fn(() => Buffer.from("fake-ca") as any),
        });
      });

      it("passes CA to TLS socket", () => {
        const stream = new Stream(1, {} as any);

        agent.handleDefaultRequestStream(stream);

        expect(connect).toHaveBeenCalledWith(expect.objectContaining({
          host: "kubernetes.default.svc",
          port: 443,
          ca: expect.any(Buffer),
        }), expect.any(Function));
      });
    });

    describe("given CA file does not exist", () => {
      beforeEach(() => {
        agent = new AgentProxy({
          boredServer: "https://bored.acme.org",
          boredToken: "foo.bar.baz",
          idpPublicKey: "this-is-not-valid"
        },
        serviceAccountTokenProviderMock,
        { 
          tlsConnect: connect,
          fileExists: vi.fn(() => false),
          readFile: vi.fn(),
        });
      });

      it("does not pass CA to TLS socket", () => {
        const stream = new Stream(1, {} as any);

        agent.handleDefaultRequestStream(stream);

        expect(connect).toHaveBeenCalledWith(expect.not.objectContaining({
          ca: expect.anything(),
        }), expect.any(Function));
      });

      it("does not configure 'reject unauthorized' to TLS socket", () => {
        const stream = new Stream(1, {} as any);

        agent.handleDefaultRequestStream(stream);

        expect(connect).toHaveBeenCalledWith(expect.not.objectContaining({
          rejectUnauthorized: false,
        }), expect.any(Function));
      });
    });
  });

  describe("IDP keys", () => {
    const pairA = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const pairB = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const keyA = pairA.publicKey;
    const keyB = pairB.publicKey;
    const token = (privateKey: KeyObject, kid: string, algorithm: jwt.Algorithm) =>
      jwt.sign({ sub: "johndoe" }, privateKey, { algorithm, keyid: kid });
    const jwks = (...keys: object[]) => ({ body: JSON.stringify({ keys }) });
    const notFound = () => Object.assign(new Error("Response code 404 (Not Found)"), { response: { statusCode: 404 } });
    let httpGet: ReturnType<typeof vi.fn>;

    const newAgent = (idpPublicKey = "") => new AgentProxy({
      boredServer: "https://bored.acme.org",
      boredToken: "foo.bar.baz",
      idpPublicKey,
    },
    serviceAccountTokenProviderMock,
    {
      tlsConnect: connect,
      fileExists: vi.fn(() => false),
      readFile: vi.fn(),
      httpGet,
    });
    const keysOf = (agent: AgentProxy) => (agent as any).idpKeys;
    const sync = (agent: AgentProxy) => (agent as any).syncIdpKeysFromServer();

    beforeEach(() => {
      httpGet = vi.fn();
    });

    it("fetches the key set", async () => {
      httpGet.mockResolvedValueOnce(jwks(
        { ...keyA.export({ format: "jwk" }), kid: "a", use: "sig" },
        { ...keyB.export({ format: "jwk" }), kid: "b", use: "sig" },
        { ...keyA.export({ format: "jwk" }), use: "sig" },
      ));
      const agent = newAgent();

      await sync(agent);

      expect(httpGet).toHaveBeenCalledWith("https://bored.acme.org/.well-known/jwks.json", expect.objectContaining({ retry: { limit: 6 } }));
      expect(keysOf(agent).keyFor("a").algorithms).toEqual(["RS256", "RS384", "RS512"]);
      expect(keysOf(agent).keyFor("b").algorithms).toEqual(["ES256"]);
      expect(keysOf(agent).keyFor(undefined)).toBeDefined();
    });

    it("falls back to the PEM endpoint on a Bored without the key set", async () => {
      httpGet
        .mockRejectedValueOnce(notFound())
        .mockResolvedValueOnce({ body: keyB.export({ format: "pem", type: "spki" }).toString() });
      const agent = newAgent();

      await sync(agent);

      expect(httpGet).toHaveBeenLastCalledWith("https://bored.acme.org/.well-known/public_key", expect.anything());
      expect(keysOf(agent).keyFor("any").algorithms).toEqual(["ES256"]);
    });

    it("fails on other errors", async () => {
      httpGet.mockRejectedValueOnce(Object.assign(new Error("boom"), { response: { statusCode: 500 } }));

      await expect(sync(newAgent())).rejects.toThrow("boom");
      expect(httpGet).toHaveBeenCalledTimes(1);
    });

    it("re-fetches the key set once on an unknown kid, with fewer retries", async () => {
      httpGet.mockResolvedValueOnce(jwks({ ...keyA.export({ format: "jwk" }), kid: "a" }));
      const agent = newAgent();

      await sync(agent);
      vi.useFakeTimers({ toFake: ["Date"] });

      try {
        vi.setSystemTime(Date.now() + 60_000);
        httpGet.mockResolvedValueOnce(jwks(
          { ...keyA.export({ format: "jwk" }), kid: "a" },
          { ...keyB.export({ format: "jwk" }), kid: "b" },
        ));

        expect(keysOf(agent).needsRefresh(token(pairB.privateKey, "b", "ES256"))).toBe(true);
        await Promise.all([keysOf(agent).refresh(), keysOf(agent).refresh()]);

        expect(httpGet).toHaveBeenCalledTimes(2);
        expect(httpGet).toHaveBeenLastCalledWith("https://bored.acme.org/.well-known/jwks.json", expect.objectContaining({ retry: { limit: 1 } }));
        expect(keysOf(agent).keyFor("b").algorithms).toEqual(["ES256"]);
        expect(keysOf(agent).needsRefresh(token(pairA.privateKey, "c", "RS256"))).toBe(false);
      } finally {
        vi.useRealTimers();
      }
    });

    it("uses a hand-set IDP_PUBLIC_KEY without fetching", async () => {
      const agent = newAgent(keyA.export({ format: "pem", type: "spki" }).toString());

      expect(keysOf(agent).isReady).toBe(true);
      expect(keysOf(agent).keyFor("any").algorithms).toEqual(["RS256", "RS384", "RS512"]);
      expect(keysOf(agent).needsRefresh(token(pairB.privateKey, "any", "ES256"))).toBe(false);
      expect(httpGet).not.toHaveBeenCalled();
    });
  });
});
