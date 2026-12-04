// Loaded before SDK imports. In-process network denial complements Node's filesystem/process permissions.
import net from "node:net";
import tls from "node:tls";
import http from "node:http";
import https from "node:https";
import http2 from "node:http2";
import dgram from "node:dgram";
import dns from "node:dns";
import { syncBuiltinESMExports } from "node:module";
let attempts = 0;
const deny = () => { attempts++; throw new Error("offline_network_denied"); };
for (const [object, keys] of [[net, ["connect", "createConnection", "createServer"]], [net.Socket.prototype, ["connect"]], [tls, ["connect", "createServer"]], [http, ["request", "get", "createServer"]], [https, ["request", "get", "createServer"]], [http2, ["connect", "createServer", "createSecureServer"]], [dgram, ["createSocket"]], [dns, ["lookup", "resolve"]], [dns.promises, ["lookup", "resolve"]]]) {
  for (const key of keys) object[key] = deny;
}
globalThis.fetch = deny;
globalThis.WebSocket = class { constructor() { deny(); } };
syncBuiltinESMExports();
Object.defineProperty(globalThis, "__piOfflineGuard", { value: Object.freeze({ attempts: () => attempts }), writable: false, configurable: false });
