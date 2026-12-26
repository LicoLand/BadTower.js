/**
 * Self-hosted Node.js & Docker container SQLite factory for `BlindRoomStore`
 * backed by `pactium/storage/node-sqlite` (`node:sqlite` `DatabaseSync`).
 *
 * Lives on subpath `@badtower/station-core/node-sqlite` so the main
 * `@badtower/station-core` entrypoint remains 100% zero-`node:*` for
 * Cloudflare Workers (`workerd`).
 */
import {
  createNodeSqliteStoragePort,
  type NodeSqliteStorageOptions,
} from "pactium/storage/node-sqlite";
import { BlindRoomStore } from "./blind-room";
import type { StoreMeter } from "./store";

export interface NodeSqliteBlindRoomStoreOptions extends NodeSqliteStorageOptions {
  readonly capacityBytes?: () => number;
  readonly meter?: StoreMeter;
  readonly binaryTokenDomain?: Uint8Array;
}

export function createNodeSqliteBlindRoomStore(
  options: NodeSqliteBlindRoomStoreOptions = {},
): { store: BlindRoomStore; sqlitePath: string } {
  const port = createNodeSqliteStoragePort(options);
  const store = new BlindRoomStore({
    storage: port,
    capacityBytes: options.capacityBytes ?? (() => 1_000_000_000),
    ...(options.meter !== undefined ? { meter: options.meter } : {}),
    ...(options.binaryTokenDomain !== undefined
      ? { binaryTokenDomain: options.binaryTokenDomain }
      : {}),
  });
  return { store, sqlitePath: port.sqlitePath };
}
