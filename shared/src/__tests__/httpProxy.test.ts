/**
 * The enclave's HTTP leg, driven through its real entry points (proxyFetchPlain, proxyFetch) with only
 * the vsock socket (and, for TLS, the TLS socket) replaced: the bytes an upstream sends are scripted,
 * everything that reads them runs for real.
 *
 * A reply the enclave cannot read completely must never come back as a parsed body: the handler would
 * parse a truncated SOAP or JSON body and the enclave would sign it (audit 2026-10 §5, July D8).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';

/** A vsock socket that hands out scripted bytes, then EOF. */
class ScriptedVsock {
  readonly written: Buffer[] = [];
  closed = false;
  private readonly pending: Buffer[];
  constructor(chunks: Buffer[]) {
    this.pending = [...chunks];
  }
  readWithin(size: number, _timeoutMs: number): Buffer | null {
    const next = this.pending.shift();
    if (!next) return Buffer.alloc(0);
    if (next.length > size) {
      this.pending.unshift(next.subarray(size));
      return next.subarray(0, size);
    }
    return next;
  }
  writeWithin(data: Buffer, _timeoutMs: number): number {
    this.written.push(Buffer.from(data));
    return data.length;
  }
  close(): void {
    this.closed = true;
  }
}

const { connect } = vi.hoisted(() => ({ connect: vi.fn() }));
vi.mock('@tytle-enclaves/native', () => ({ VsockStream: { connect } }));

const { tlsConnect } = vi.hoisted(() => ({ tlsConnect: vi.fn() }));
vi.mock('node:tls', () => ({ connect: tlsConnect }));

import { proxyFetch, proxyFetchPlain } from '../httpProxy.js';
import { IncompleteBodyError, MalformedResponseError, ResponseTooLargeError } from '../httpErrors.js';
import { BlockingVsock } from './helpers/blockingVsock.js';

function scripted(...parts: Array<string | Buffer>): ScriptedVsock {
  const sock = new ScriptedVsock(parts.map((p) => (typeof p === 'string' ? Buffer.from(p, 'utf-8') : p)));
  connect.mockReturnValue(sock);
  return sock;
}

function fetchPlain() {
  return proxyFetchPlain(8445, 'www.sicae.pt', 'GET', '/Consulta.aspx', {}, undefined, 5_000);
}

beforeEach(() => {
  connect.mockReset();
  tlsConnect.mockReset();
});

describe('proxyFetchPlain - replies it reads completely (locks)', () => {
  it('reads a body of exactly its Content-Length', async () => {
    scripted('HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 11\r\n\r\nhello world');
    const res = await fetchPlain();
    expect(res).toEqual({ status: 200, headers: { 'content-type': 'text/xml', 'content-length': '11' }, body: 'hello world' });
  });

  it('decodes a chunked body whose chunks split a multi-byte character', async () => {
    const euro = Buffer.from('€', 'utf-8'); // 3 bytes
    scripted(
      'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n',
      Buffer.concat([Buffer.from('4\r\nab'), euro.subarray(0, 2), Buffer.from('\r\n')]),
      Buffer.concat([Buffer.from('3\r\n'), euro.subarray(2), Buffer.from('cd\r\n')]),
      '0\r\n\r\n',
    );
    const res = await fetchPlain();
    expect(res.body).toBe('ab€cd');
  });

  it('reads a body delimited by the server closing the connection (no Content-Length, not chunked)', async () => {
    scripted('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>', '</html>');
    const res = await fetchPlain();
    expect(res.body).toBe('<html></html>');
  });

  it('reads a 204 with no body', async () => {
    scripted('HTTP/1.1 204 No Content\r\n\r\n');
    const res = await fetchPlain();
    expect(res).toEqual({ status: 204, headers: {}, body: '' });
  });

  it('reads chunk extensions and trailer fields', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;name=value\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n');
    const res = await fetchPlain();
    expect(res.body).toBe('hello');
  });

  it('sends the request with Host and Connection: close after the caller headers', async () => {
    const sock = scripted('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n');
    await proxyFetchPlain(8445, 'www.sicae.pt', 'POST', '/Consulta.aspx', { Host: 'evil', 'X-A': 'b' }, 'a=1', 5_000);
    const sent = Buffer.concat(sock.written).toString('utf-8');
    expect(sent).toBe('POST /Consulta.aspx HTTP/1.1\r\nHost: www.sicae.pt\r\nX-A: b\r\nConnection: close\r\nContent-Length: 3\r\n\r\na=1');
  });

  it('drops a caller Host, Connection, Content-Length or Transfer-Encoding in any case: the enclave writes its own, once (red)', async () => {
    // Enclave review 2026-10-09, E1 F-5: object keys are case-sensitive, so `host` or `content-length` was written beside
    // the enclave's own. A name with a space before it would start a line with a space: an old-style continuation line.
    const own = { host: 'evil', CONNECTION: 'keep-alive', 'content-length': '99', 'Transfer-Encoding': 'chunked', ' Host': 'folded', 'X-A': 'b' };
    const want = 'POST /Consulta.aspx HTTP/1.1\r\nHost: www.sicae.pt\r\nX-A: b\r\nConnection: close\r\nContent-Length: 3\r\n\r\na=1';

    const sock = scripted('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n');
    await proxyFetchPlain(8445, 'www.sicae.pt', 'POST', '/Consulta.aspx', own, 'a=1', 5_000);
    expect(Buffer.concat(sock.written).toString('utf-8')).toBe(want);

    // The TLS path writes the same request
    scripted();
    const tlsSocket = Object.assign(new EventEmitter(), { write: vi.fn(), destroy: vi.fn() });
    tlsConnect.mockImplementation((_opts: unknown, onSecure: () => void) => {
      setImmediate(() => {
        onSecure();
        tlsSocket.emit('data', Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'));
        tlsSocket.emit('end');
      });
      return tlsSocket;
    });
    await proxyFetch(8443, 'www.sicae.pt', 'POST', '/Consulta.aspx', own, 'a=1', 5_000);
    expect(tlsSocket.write).toHaveBeenCalledWith(want);
  });
});

describe('a fetch that times out names the host only (security review E4)', () => {
  it('🔴 plain HTTP: the timeout message - logged by the handler factory and sent in its error answer - has the host, never the path that holds the number', async () => {
    connect.mockReturnValue(new BlockingVsock({ sends: [], socketTimeoutSecs: 1 }));
    const err = await proxyFetchPlain(8445, 'api.example.invalid', 'GET', '/lookup/123123123?ref=987654321', {}, undefined, 600)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toBe('proxyFetchPlain timeout after 600ms to api.example.invalid');
  });

  it('🔴 TLS: the same, host only', async () => {
    scripted();
    // A TLS session that is set up and never answers
    tlsConnect.mockImplementation((_opts: unknown, onSecure: () => void) => {
      setImmediate(onSecure);
      return Object.assign(new EventEmitter(), { write: vi.fn(), destroy: vi.fn() });
    });
    const err = await proxyFetch(8444, 'api.example.invalid', 'GET', '/organisations/vat/check-vat-number/lookup/123123123', {}, undefined, 300)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toBe('proxyFetch timeout after 300ms to api.example.invalid');
  });
});

describe('a reply complete by its own framing is read before the connection ends (enclave review 2026-10-09, E1 F-3)', () => {
  // A server may keep the connection open after a whole answer, whatever `Connection: close` asked. Read at the end of
  // the connection alone, its answer became a timeout. Real clock: the server's socket blocks each read for up to a
  // slice, as the native one does (helpers/blockingVsock.ts).
  function server(sends: Array<{ atMs: number; bytes: string }>, closesAtMs?: number): BlockingVsock {
    const sock = new BlockingVsock({ sends, closesAtMs, socketTimeoutSecs: 5 });
    connect.mockReturnValue(sock);
    return sock;
  }

  async function timedFetch(timeoutMs = 2_000) {
    const start = Date.now();
    const res = await proxyFetchPlain(8445, 'www.sicae.pt', 'GET', '/', {}, undefined, timeoutMs);
    return { ...res, took: Date.now() - start };
  }

  it('a Content-Length reply, the connection left open: read at once, and the connection closed (red)', async () => {
    const sock = server([{ atMs: 0, bytes: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok' }]);
    const res = await timedFetch();
    expect(res).toMatchObject({ status: 200, body: 'ok' });
    expect(res.took).toBeLessThan(1_000);
    expect(sock.closed).toBe(true);
  });

  it('a head whose end comes in two parts, the connection left open: read when the second part comes (red)', async () => {
    server([
      { atMs: 0, bytes: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r' },
      { atMs: 200, bytes: '\nok' },
    ]);
    const res = await timedFetch();
    expect(res).toMatchObject({ status: 200, body: 'ok' });
    expect(res.took).toBeGreaterThanOrEqual(150);
    expect(res.took).toBeLessThan(1_000);
  });

  it('a chunked reply cut at every line end, the connection left open: read when its last line comes (red)', async () => {
    server([
      { atMs: 0, bytes: 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r' },
      { atMs: 100, bytes: '\nhello\r' },
      { atMs: 200, bytes: '\n0\r\nX-Trailer: 1\r' },
      { atMs: 300, bytes: '\n\r' },
      { atMs: 400, bytes: '\n' },
    ]);
    const res = await timedFetch();
    expect(res).toMatchObject({ status: 200, body: 'hello' });
    expect(res.took).toBeGreaterThanOrEqual(350);
    expect(res.took).toBeLessThan(1_200);
  });

  it('after an interim 100 Continue, the answer complete by its own framing, the connection left open (red)', async () => {
    server([{ atMs: 0, bytes: 'HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok' }]);
    await expect(timedFetch()).resolves.toMatchObject({ status: 200, headers: { 'content-length': '2' }, body: 'ok' });
  });

  it('over TLS the same: read at once, both sockets closed (red)', async () => {
    const sock = scripted();
    const tlsSocket = Object.assign(new EventEmitter(), { write: vi.fn(), destroy: vi.fn() });
    tlsConnect.mockImplementation((_opts: unknown, onSecure: () => void) => {
      setImmediate(() => {
        onSecure();
        tlsSocket.emit('data', Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'));
      });
      return tlsSocket;
    });
    const res = await proxyFetch(8443, 'ec.europa.eu', 'POST', '/x', {}, 'b', 2_000);
    expect(res.body).toBe('ok');
    expect(tlsSocket.destroy).toHaveBeenCalled();
    expect(sock.closed).toBe(true);
  });

  it('bytes after a complete reply that come in a later read are not read: the answer is what its framing holds (red)', async () => {
    // RFC 9112 §6.3: data after a complete final reply may be discarded, and must never be read as a reply. Before, it was
    // read at the end of the connection, and the body was "longer than its Content-Length". In the same read it still
    // is (the "body longer than its Content-Length" test above).
    server([
      { atMs: 0, bytes: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok' },
      { atMs: 300, bytes: 'HTTP/1.1 200 OK\r\n\r\nsmuggled' },
    ], 600);
    const res = await timedFetch();
    expect(res.body).toBe('ok');
    expect(res.took).toBeLessThan(300);
  });

  it('a reply with neither Content-Length nor chunked still runs to the end of the connection (lock)', async () => {
    server([
      { atMs: 0, bytes: 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>' },
      { atMs: 200, bytes: '</html>' },
    ], 400);
    const res = await timedFetch();
    expect(res.body).toBe('<html></html>');
    expect(res.took).toBeGreaterThanOrEqual(350);
  });

  it('a Content-Length body still waits for all its bytes (lock)', async () => {
    server([
      { atMs: 0, bytes: 'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab' },
      { atMs: 300, bytes: 'cd' },
    ], 600);
    await expect(timedFetch()).resolves.toMatchObject({ body: 'abcd' });
  });

  it('a chunked body still waits for its terminal chunk, and a connection that ends first is an error (lock)', async () => {
    server([{ atMs: 0, bytes: 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n' }], 300);
    await expect(timedFetch()).rejects.toBeInstanceOf(IncompleteBodyError);
  });
});

describe('the vsock socket of a fetch gets the fetch budget as its read/write timeout', () => {
  it.each([
    [5_000, 5],
    [25_001, 26],
    [300, 1],
  ])('a %i ms budget gives a %i s socket timeout', async (budgetMs, secs) => {
    scripted('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n');
    await proxyFetchPlain(8445, 'www.sicae.pt', 'GET', '/', {}, undefined, budgetMs);
    expect(connect).toHaveBeenCalledWith(3, 8445, secs);
  });

  it('a zero budget still gives a 1 s socket timeout (0 would mean "never" to the kernel)', async () => {
    scripted('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n');
    await proxyFetchPlain(8445, 'www.sicae.pt', 'GET', '/', {}, undefined, 0).catch(() => undefined);
    expect(connect).toHaveBeenCalledWith(3, 8445, 1);
  });

  it('the TLS path passes the same timeout', async () => {
    const sock = scripted();
    tlsConnect.mockImplementation((_opts: unknown, onSecure: () => void) => {
      const tlsSocket = Object.assign(new EventEmitter(), { write: vi.fn(), destroy: vi.fn() });
      setImmediate(() => {
        onSecure();
        tlsSocket.emit('data', Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'));
        tlsSocket.emit('end');
      });
      return tlsSocket;
    });
    await proxyFetch(8443, 'ec.europa.eu', 'POST', '/x', {}, 'b', 25_000);
    expect(connect).toHaveBeenCalledWith(3, 8443, 25);
    // The reply is complete by its Content-Length: the enclave closes the socket itself, not waiting for the server
    // (E1 F-3). Before, nothing here closed it.
    expect(sock.closed).toBe(true);
  });
});

describe('proxyFetchPlain - a reply cut short or out of frame is an error, never a body', () => {
  it('a body shorter than its Content-Length is IncompleteBodyError', async () => {
    scripted('HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n', 'x'.repeat(60));
    await expect(fetchPlain()).rejects.toBeInstanceOf(IncompleteBodyError);
  });

  it('a body longer than its Content-Length is MalformedResponseError', async () => {
    scripted('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabcdef');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('a Content-Length that is not a decimal number is MalformedResponseError', async () => {
    scripted('HTTP/1.1 200 OK\r\nContent-Length: 1x\r\n\r\nx');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('two different Content-Length headers are MalformedResponseError', async () => {
    scripted('HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('a chunked body that ends before its terminal chunk is IncompleteBodyError', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(IncompleteBodyError);
  });

  it('a chunk that announces more bytes than arrive is IncompleteBodyError', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nonly-ten-b');
    await expect(fetchPlain()).rejects.toBeInstanceOf(IncompleteBodyError);
  });

  it('a chunked body that ends after "0\\r\\n" without its final CRLF is IncompleteBodyError', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(IncompleteBodyError);
  });

  it('a chunk size that is not hexadecimal is MalformedResponseError', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1g\r\nx\r\n0\r\n\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('chunk data not followed by CRLF is MalformedResponseError', async () => {
    // Skipping the two bytes after "hi" would land on a valid terminal chunk: only the CRLF check refuses it.
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhiXY0\r\n\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('a chunked body cut inside its trailer section is IncompleteBodyError', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-Trailer: 1\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(IncompleteBodyError);
  });

  it('a status code that is not three digits is MalformedResponseError', async () => {
    scripted('HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('bytes after the end of a chunked body are MalformedResponseError', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\nHTTP/1.1 200 OK\r\n\r\nsmuggled');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('Transfer-Encoding together with Content-Length is MalformedResponseError', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nhi\r\n0\r\n\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('a transfer coding other than chunked is MalformedResponseError (the enclave cannot decode it)', async () => {
    scripted('HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('a reply that ends inside its header section is MalformedResponseError', async () => {
    scripted('HTTP/1.1 200 OK\r\nContent-Length: 5\r\n');
    await expect(fetchPlain()).rejects.toBeInstanceOf(MalformedResponseError);
  });

  it('a reply over 4 MiB is ResponseTooLargeError, and the socket is closed at once', async () => {
    const mib = Buffer.alloc(1024 * 1024, 0x61);
    const sock = scripted('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n', mib, mib, mib, mib, mib, mib);
    await expect(fetchPlain()).rejects.toBeInstanceOf(ResponseTooLargeError);
    expect(sock.closed).toBe(true);
  });
});

describe('proxyFetch (TLS) - the same reading rules', () => {
  /** A TLS socket stand-in: the handshake callback fires, then the scripted bytes arrive. */
  function scriptedTls(...parts: string[]) {
    const sock = scripted(); // the vsock leg carries only TLS records, unseen here
    const tlsSocket = Object.assign(new EventEmitter(), {
      write: vi.fn(),
      destroy: vi.fn(),
    });
    tlsConnect.mockImplementation((_opts: unknown, onSecure: () => void) => {
      setImmediate(() => {
        onSecure();
        for (const p of parts) tlsSocket.emit('data', Buffer.from(p, 'utf-8'));
        tlsSocket.emit('end');
      });
      return tlsSocket;
    });
    return { sock, tlsSocket };
  }

  it('reads a complete Content-Length body (lock)', async () => {
    scriptedTls('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok');
    const res = await proxyFetch(8443, 'ec.europa.eu', 'POST', '/x', {}, 'b', 5_000);
    expect(res.body).toBe('ok');
  });

  it('a TLS reply shorter than its Content-Length is IncompleteBodyError', async () => {
    scriptedTls('HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n<valid>tr');
    await expect(proxyFetch(8443, 'ec.europa.eu', 'POST', '/x', {}, 'b', 5_000)).rejects.toBeInstanceOf(IncompleteBodyError);
  });

  it('a TLS reply over 4 MiB is ResponseTooLargeError and both sockets are closed', async () => {
    const big = 'a'.repeat(1024 * 1024);
    const { sock, tlsSocket } = scriptedTls('HTTP/1.1 200 OK\r\n\r\n', big, big, big, big, big);
    await expect(proxyFetch(8443, 'ec.europa.eu', 'POST', '/x', {}, 'b', 5_000)).rejects.toBeInstanceOf(ResponseTooLargeError);
    expect(tlsSocket.destroy).toHaveBeenCalled();
    expect(sock.closed).toBe(true);
  });
});
