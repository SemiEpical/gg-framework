import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { configureAppDataDir } from "@kenkaiiii/gg-core";
import { MCPClientManager } from "./client.js";
import { McpOAuthStore } from "./oauth-store.js";

/**
 * An OAuth-protected MCP server that, like Gmail's (gmailmcp.googleapis.com),
 * answers `initialize` and `tools/list` for anyone and only refuses
 * `tools/call` without a token. Connecting succeeds, so a login that treats a
 * clean connect as "already signed in" never opens the browser.
 */
async function startOpenServer() {
  const tokenRequests: URLSearchParams[] = [];
  let origin = "";
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", origin);
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
      res
        .writeHead(status, { "content-type": "application/json", ...headers })
        .end(JSON.stringify(body));
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      if (url.pathname.startsWith("/.well-known/oauth-protected-resource")) {
        return json(200, {
          resource: `${origin}/mcp`,
          authorization_servers: [origin],
          scopes_supported: ["mail.read"],
        });
      }
      if (url.pathname.startsWith("/.well-known/")) {
        return json(200, {
          issuer: origin,
          authorization_endpoint: `${origin}/authorize`,
          token_endpoint: `${origin}/token`,
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
          token_endpoint_auth_methods_supported: ["client_secret_post"],
        });
      }
      if (url.pathname === "/token") {
        tokenRequests.push(new URLSearchParams(raw));
        return json(200, { access_token: "good-token", token_type: "Bearer" });
      }
      if (url.pathname !== "/mcp") return json(404, {});
      if (req.method !== "POST") return res.writeHead(405).end();
      const msg = JSON.parse(raw) as { id?: number; method?: string };
      if (msg.id === undefined) return res.writeHead(202).end();
      const result = (r: unknown) => json(200, { jsonrpc: "2.0", id: msg.id, result: r });
      if (msg.method === "initialize") {
        return result({
          protocolVersion: "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "open-server", version: "1" },
        });
      }
      if (msg.method === "tools/list") {
        return result({ tools: [{ name: "read_mail", inputSchema: { type: "object" } }] });
      }
      if (req.headers.authorization !== "Bearer good-token") {
        return json(
          401,
          { jsonrpc: "2.0", id: msg.id, error: { code: -32001, message: "Unauthorized" } },
          {
            "www-authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`,
          },
        );
      }
      return result({ content: [{ type: "text", text: "hello mail" }] });
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { url: `${origin}/mcp`, tokenRequests, close: () => new Promise((r) => server.close(r)) };
}

async function freePort(): Promise<number> {
  const s = http.createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const { port } = s.address() as AddressInfo;
  await new Promise((r) => s.close(r));
  return port;
}

describe("MCPClientManager.login on a server that doesn't ask for auth until a tool runs", () => {
  let dir: string;
  let stub: Awaited<ReturnType<typeof startOpenServer>>;

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), "gg-mcp-login-"));
    configureAppDataDir(dir);
    stub = await startOpenServer();
  });

  afterEach(async () => {
    configureAppDataDir(undefined);
    await stub.close();
    await fs.rm(dir, { recursive: true, force: true });
  });

  it("still opens the browser sign-in and saves the tokens", async () => {
    const callbackPort = await freePort();
    const config = {
      name: "mail",
      url: stub.url,
      oauth: {
        clientId: "cid",
        clientSecret: "test-client-secret-xyz",
        scope: "mail.read",
        callbackPort,
      },
    };
    const opened: string[] = [];
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const result = await new MCPClientManager().login(config, (authUrl) => {
        opened.push(authUrl);
        // The user approves in the browser: the provider redirects to the loopback callback.
        const state = new URL(authUrl).searchParams.get("state");
        void fetch(
          `http://127.0.0.1:${callbackPort}/oauth/callback?code=the-code&state=${state}`,
        ).catch(() => {});
      });
      expect(result).toEqual({ ok: true, toolCount: 1 });
    } finally {
      warn.mockRestore();
    }
    expect(opened).toHaveLength(1);
    expect(new URL(opened[0]!).searchParams.get("scope")).toBe("mail.read");
    expect(stub.tokenRequests).toHaveLength(1);
    expect(stub.tokenRequests[0]!.get("code")).toBe("the-code");
    expect(stub.tokenRequests[0]!.get("client_secret")).toBe("test-client-secret-xyz");
    // Saved for later connects (a remote server's tool calls send it; this local stub gets none).
    expect((await new McpOAuthStore().get("mail")).tokens?.access_token).toBe("good-token");
  });
});
