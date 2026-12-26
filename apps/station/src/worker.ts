/**
 * BadTower Station Worker: the mailbox and verifiable blind-room relay's
 * public edge. It terminates TLS, verifies the station admission credential
 * in constant time, and routes:
 * - `cordinary.mailbox.v1` WebSocket listener on `/v1/mailbox`
 * - `cordinary.room.v1` verifiable blind-room listener & Pactium HTTP
 *   endpoints on `/v1/rooms/<roomId64Hex>`
 * - Native protocol-neutral mailbox contract on `/v1/native/…`
 * - Revocation on `/v1/revoke`
 * - Aggregate cost meters on `/v1/metrics`
 * - Liveness on `/healthz`
 *
 * No request reaches a Durable Object before verification, and every
 * failure answers a bare status with the shared security headers.
 */
import {
  METRICS,
  REVOKE_BODY_BYTES,
  StationCredentials,
  emptyNoStore,
  handleNativeRequest,
  readBoundedBody,
  resolvePlan,
  secureResponse,
  toHex,
  type Operation,
  type PlanName,
} from "@badtower/station-core";
import { isMailboxUpgrade, isRoomUpgrade } from "@badtower/plugin-cordinary";

export { Mailbox } from "./mailbox";
export { BlindRoom } from "./room";

const BIND_NOT_AFTER_HEADER = "x-badtower-bind-not-after";
const ROOM_ROUTE = /^\/v1\/rooms\/([0-9a-f]{64})(?:\/(config|commits|snapshots|sync|revoke))?$/;
const MAX_ROOM_CONFIG_JSON_BYTES = 131_072;
const MAX_ROOM_COMMIT_JSON_BYTES = 1_048_576;
const MAX_ROOM_SNAPSHOT_JSON_BYTES = 3_145_728;

let credentials: StationCredentials | null = null;

function admission(env: Env): StationCredentials {
  credentials ??= new StationCredentials(
    env.BADTOWER_STATION_KEY,
    env.BADTOWER_METRICS_KEY,
  );
  return credentials;
}

function upgradeRequest(request: Request, notAfter: number): Request {
  const headers = new Headers(request.headers);
  headers.delete(BIND_NOT_AFTER_HEADER);
  headers.set(BIND_NOT_AFTER_HEADER, String(notAfter));
  return new Request(request.url, { method: request.method, headers });
}

async function readJsonText(request: Request, maxBytes: number): Promise<string | null> {
  const contentType = request.headers.get("Content-Type") ?? "";
  if (!contentType.startsWith("application/json")) return null;
  const read = await readBoundedBody(request, maxBytes + 1);
  if (read.kind !== "ok" || read.bytes.length > maxBytes) return null;
  return new TextDecoder().decode(read.bytes);
}

function rawJsonResponse(bodyJson: string, status = 200): Response {
  if (bodyJson.length === 0) return emptyNoStore(status);
  return secureResponse(bodyJson, {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/** The closed operation label every inbound request is metered under. */
function operationFor(method: string, pathname: string): Operation {
  if (method === "GET" && pathname === "/healthz") return "healthz";
  if (method === "GET" && pathname === "/v1/mailbox") return "mailbox_ws";
  if (method === "POST" && pathname === "/v1/revoke") return "revoke";
  if (method === "GET" && pathname === "/v1/metrics") return "metrics";
  const room = ROOM_ROUTE.exec(pathname);
  if (room !== null) {
    const action = room[2];
    if (action === undefined && method === "GET") return "room_ws";
    if (action === "config" && method === "POST") return "room_config";
    if (action === "commits" && method === "POST") return "room_commit";
    if (action === "snapshots" && method === "POST") return "room_snapshot";
    if (action === "sync" && method === "GET") return "room_sync";
    if (action === "revoke" && method === "POST") return "room_revoke";
    return "other";
  }
  const native = /^\/v1\/native\/(\w+)$/.exec(pathname)?.[1];
  if (
    native === "reserve" ||
    native === "submit" ||
    native === "claim" ||
    native === "settle" ||
    native === "capacity" ||
    native === "version"
  ) {
    return native;
  }
  return "other";
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    let plan: PlanName;
    try {
      // A plan/capacity combination the platform cannot honor fails
      // closed at the edge, not silently inside a mailbox.
      plan = resolvePlan(env).name;
    } catch {
      return secureResponse("station misconfigured\n", {
        status: 500,
        headers: { "Content-Type": "text/plain" },
      });
    }
    METRICS.workerRequest(operationFor(request.method, url.pathname), plan);
    const allowPlaintext = String(env.BADTOWER_ALLOW_PLAINTEXT);
    if (url.protocol !== "https:" && allowPlaintext !== "true") {
      return emptyNoStore(403);
    }
    if (request.method === "GET" && url.pathname === "/healthz") {
      return secureResponse("ok\n", { headers: { "Content-Type": "text/plain" } });
    }
    if (request.method === "GET" && url.pathname === "/v1/metrics") {
      if (!admission(env).verifyOperator(request.headers.get("Authorization"))) {
        return emptyNoStore(401);
      }
      return secureResponse(METRICS.export(plan), {
        headers: { "Content-Type": "text/plain; version=0.0.4" },
      });
    }
    if (request.method === "GET" && url.pathname === "/v1/mailbox") {
      if (!isMailboxUpgrade(request)) return emptyNoStore(400);
      const seen = await admission(env).verifyBearer(
        request.headers.get("Authorization"),
      );
      if (seen.kind === "bad") return emptyNoStore(401);
      const stub = env.MAILBOX.getByName(toHex(seen.mailboxId));
      const res = await stub.fetch(upgradeRequest(request, seen.notAfter));
      return res.status === 101 ? res : emptyNoStore(res.status);
    }
    const roomMatch = ROOM_ROUTE.exec(url.pathname);
    if (roomMatch !== null) {
      const roomIdHex = roomMatch[1]!;
      const action = roomMatch[2];
      if (action === "revoke" && request.method === "POST") {
        if (!admission(env).verifyOperator(request.headers.get("Authorization"))) {
          return emptyNoStore(401);
        }
        await env.BLIND_ROOM.getByName(roomIdHex).revoke();
        return emptyNoStore(204);
      }
      if (action === undefined && request.method === "GET") {
        if (!isRoomUpgrade(request)) return emptyNoStore(400);
        const seen = await admission(env).verifyBearer(
          request.headers.get("Authorization"),
        );
        if (seen.kind === "bad") return emptyNoStore(401);
        const res = await env.BLIND_ROOM.getByName(roomIdHex).fetch(request);
        return res.status === 101 ? res : emptyNoStore(res.status);
      }
      const seen = await admission(env).verifyBearer(
        request.headers.get("Authorization"),
      );
      if (seen.kind === "bad") return emptyNoStore(401);
      const stub = env.BLIND_ROOM.getByName(roomIdHex);
      if (action === "config" && request.method === "POST") {
        const bodyJson = await readJsonText(request, MAX_ROOM_CONFIG_JSON_BYTES);
        if (bodyJson === null) return emptyNoStore(400);
        const result = await stub.configureRoomJson(bodyJson);
        return rawJsonResponse(result.bodyJson, result.status);
      }
      if (action === "commits" && request.method === "POST") {
        const bodyJson = await readJsonText(request, MAX_ROOM_COMMIT_JSON_BYTES);
        if (bodyJson === null) return emptyNoStore(400);
        const result = await stub.appendPactiumCommitJson(bodyJson);
        return rawJsonResponse(result.bodyJson, result.status);
      }
      if (action === "snapshots" && request.method === "POST") {
        const bodyJson = await readJsonText(request, MAX_ROOM_SNAPSHOT_JSON_BYTES);
        if (bodyJson === null) return emptyNoStore(400);
        const result = await stub.commitPactiumSnapshotJson(bodyJson);
        return rawJsonResponse(result.bodyJson, result.status);
      }
      if (action === "sync" && request.method === "GET") {
        const bodyJson = await stub.syncStateJson();
        return rawJsonResponse(bodyJson, 200);
      }
      return emptyNoStore(404);
    }
    if (request.method === "POST" && url.pathname === "/v1/revoke") {
      if (request.headers.get("Content-Type") !== "application/octet-stream") {
        return emptyNoStore(400);
      }
      const body = await readBoundedBody(request, REVOKE_BODY_BYTES + 1);
      if (body.kind !== "ok") return emptyNoStore(401);
      const mailboxId = await admission(env).verifyRevocation(body.bytes);
      if (mailboxId === null) return emptyNoStore(401);
      await env.MAILBOX.getByName(toHex(mailboxId)).revoke();
      return emptyNoStore(204);
    }
    if (url.pathname.startsWith("/v1/native/")) {
      const seen = await admission(env).verifyBearer(
        request.headers.get("Authorization"),
      );
      if (seen.kind === "bad") return emptyNoStore(401);
      const res = await handleNativeRequest(request, seen, (mailboxId) =>
        env.MAILBOX.getByName(toHex(mailboxId)));
      return res ?? emptyNoStore(404);
    }
    return emptyNoStore(404);
  },
} satisfies ExportedHandler<Env>;
