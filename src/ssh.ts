// ---------------------------------------------------------------------------
// SSH tunnel to reach a SQL Server that is only reachable from a bastion host.
//
// Uses the optional `ssh2` package (pure JavaScript); install it next to the
// server when needed:  npm install ssh2
// The tunnel listens on 127.0.0.1 on an ephemeral port and forwards each
// connection through the SSH session to the SQL Server host:port as seen FROM
// the bastion.
// ---------------------------------------------------------------------------

import * as fs from "fs";
import * as net from "net";
import type { SshSettings } from "./config.js";

export interface SshTunnel {
  port: number;
  close: () => Promise<void>;
}

export async function openSshTunnel(ssh: SshSettings, targetHost: string, targetPort: number): Promise<SshTunnel> {
  let ssh2: { Client: new () => any };
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    ssh2 = require("ssh2");
  } catch (err) {
    throw new Error(`SSH tunnelling needs the optional 'ssh2' package: run \`npm install ssh2\`. (${(err as Error).message})`);
  }

  const client = new ssh2.Client();
  await new Promise<void>((resolve, reject) => {
    client.once("ready", () => resolve());
    client.once("error", (err: Error) => reject(new Error(`SSH connection to ${ssh.host} failed: ${err.message}`)));
    client.connect({
      host: ssh.host,
      port: ssh.port ?? 22,
      username: ssh.username,
      password: ssh.password,
      privateKey: ssh.privateKeyPath ? fs.readFileSync(ssh.privateKeyPath) : undefined,
      passphrase: ssh.passphrase,
      agent: ssh.agent,
      readyTimeout: 15000,
      keepaliveInterval: 15000,
    });
  });
  // A dropped SSH session must not crash the process; the pool's own error
  // handling then discards the pool and the next call reconnects.
  client.on("error", (err: Error) => console.error(`[mssql-mcp] SSH tunnel error: ${err.message}`));

  const server = net.createServer((socket) => {
    client.forwardOut("127.0.0.1", socket.localPort ?? 0, targetHost, targetPort, (err: Error | undefined, stream: any) => {
      if (err) {
        console.error(`[mssql-mcp] SSH forward to ${targetHost}:${targetPort} failed: ${err.message}`);
        socket.destroy();
        return;
      }
      socket.pipe(stream).pipe(socket);
      stream.on("error", () => socket.destroy());
      socket.on("error", () => stream.destroy());
    });
  });

  const port = await new Promise<number>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve((server.address() as net.AddressInfo).port));
  });

  return {
    port,
    close: async () => {
      await new Promise<void>((r) => server.close(() => r()));
      client.end();
    },
  };
}
