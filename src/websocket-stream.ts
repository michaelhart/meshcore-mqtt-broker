import { Duplex } from 'node:stream';
import { WebSocket } from 'ws';

const KB = 1024;
const MB = 1024 * KB;

// Input that has arrived but is not a complete, handled MQTT packet yet
const MAX_INPUT_BEFORE_LOGIN = 64 * KB;
const MAX_INPUT_AFTER_LOGIN = 512 * KB;

// How long a socket may stay open after its stream ended without an 'end'
const END_GRACE_MS = 5000;

/**
 * The byte stream Aedes reads and writes, on top of one WebSocket.
 *
 * Writes never wait for the network. Aedes delivers at most 100 messages at a
 * time across all clients, so waiting on one slow reader would hold up everyone.
 * A reader that falls too far behind is disconnected instead.
 */
export class WebSocketStream extends Duplex {
  /** Set by Aedes */
  client: any;
  authenticated = false;
  readonly connectedAt = Date.now();
  bytesReceived = 0;
  bytesSent = 0;
  /** Most unsent output to hold for this client before it is dropped */
  maxOutputBytes = 1 * MB;
  /** Join output from this many ms into one frame. 0 sends right away. */
  batchMs = 0;
  /** Keep the socket open this long after the MQTT session ends */
  closeDelayMs = 0;
  closeReason = '';
  /** What the client's connection said about it (Cloudflare country, User-Agent), for the blocklist record */
  country?: string;
  userAgent?: string;

  private pending: Buffer[] = [];
  private pendingBytes = 0;
  private batchTimer?: NodeJS.Timeout;
  private closeTimer?: NodeJS.Timeout;
  private endTimer?: NodeJS.Timeout;

  constructor(private readonly ws: WebSocket, readonly clientIP: string) {
    super({ writableHighWaterMark: 1 * MB });

    ws.on('message', (data: Buffer) => this.receive(data));
    ws.on('close', () => {
      clearTimeout(this.closeTimer);
      if (this.destroyed) return;
      // Let Aedes read what already arrived, then make sure the stream goes away
      this.push(null);
      this.endTimer = setTimeout(() => this.destroy(), END_GRACE_MS);
      this.endTimer.unref();
    });
  }

  private receive(data: Buffer): void {
    if (this.destroyed || this.readableEnded) return;
    this.bytesReceived += data.length;
    this.push(data);

    const unhandled = this.readableLength + (this.client?._parser?._list?.length ?? 0);
    if (unhandled > (this.authenticated ? MAX_INPUT_AFTER_LOGIN : MAX_INPUT_BEFORE_LOGIN)) {
      this.destroy(new Error('too much unprocessed input'));
    }
  }

  override _read(): void {
    // Data is pushed as it arrives
  }

  override _write(chunk: Buffer, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    this.send(chunk, callback);
  }

  // One MQTT packet is written in several pieces; send them as one frame
  override _writev(chunks: { chunk: Buffer }[], callback: (error?: Error | null) => void): void {
    this.send(Buffer.concat(chunks.map(({ chunk }) => chunk)), callback);
  }

  private send(data: Buffer, callback: (error?: Error | null) => void): void {
    if (this.ws.readyState !== WebSocket.OPEN) {
      callback(new Error('WebSocket not open'));
      return;
    }
    if (this.ws.bufferedAmount + this.pendingBytes + data.length > this.maxOutputBytes) {
      this.ws.terminate();
      callback(new Error('client is reading too slowly'));
      return;
    }
    if (this.batchMs > 0) {
      this.pending.push(data);
      this.pendingBytes += data.length;
      this.batchTimer ??= setTimeout(() => this.flush(), this.batchMs);
    } else {
      this.bytesSent += data.length;
      this.ws.send(data, ignoreSendError);
    }
    callback();
  }

  private flush(): void {
    clearTimeout(this.batchTimer);
    this.batchTimer = undefined;
    if (this.pending.length === 0) return;
    const data = this.pending.length === 1 ? this.pending[0] : Buffer.concat(this.pending);
    this.pending = [];
    this.pendingBytes = 0;
    if (this.ws.readyState === WebSocket.OPEN) {
      this.bytesSent += data.length;
      this.ws.send(data, ignoreSendError);
    }
  }

  override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
    clearTimeout(this.endTimer);
    this.flush();
    if (this.ws.readyState === WebSocket.OPEN && this.closeDelayMs > 0) {
      this.closeTimer = setTimeout(() => this.ws.close(), this.closeDelayMs);
      this.closeTimer.unref();
    } else {
      this.ws.close(); // ws drops the socket if the other side does not answer
    }
    callback(error);
  }
}

// A failed send means the socket is closing, which the 'close' event reports
function ignoreSendError(): void {}
