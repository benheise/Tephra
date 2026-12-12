"""Serve corpus.json on 127.0.0.1:21000+i: GET or HEAD / answers the captured response, every other path a plain 404.
Writes targets-replay.txt (host:port per line) and replay-map.json (port -> name)."""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import asyncio, json
C = json.load(open('corpus.json'))
BASE = 21000
SKIP = {'content-length', 'transfer-encoding', 'connection', 'content-encoding', 'keep-alive'}


def render(item, head):
    body = item['body'].encode('utf-8', 'replace')
    lines = ['HTTP/1.1 %d %s' % (item['status'], 'OK' if item['status'] == 200 else 'Status')]
    lines += ['%s: %s' % (k, v) for k, v in item['headers'] if k.lower() not in SKIP]
    lines += ['Content-Length: %d' % len(body), 'Connection: close']
    return ('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1', 'replace') + (b'' if head else body)


NF = b'HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found'


def handler(item):
    async def h(reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), 10)
            while True:
                l = await asyncio.wait_for(reader.readline(), 10)
                if l in (b'\r\n', b'\n', b''):
                    break
            parts = line.decode('latin-1').split()
            path = parts[1] if len(parts) > 1 else '/'
            if path.split('?')[0] == '/':
                writer.write(render(item, parts[0] == 'HEAD'))
            else:
                writer.write(NF)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
    return h


async def main():
    with open('targets-replay.txt', 'w') as t:
        for i, item in enumerate(C):
            await asyncio.start_server(handler(item), '127.0.0.1', BASE + i)
            t.write('127.0.0.1:%d\n' % (BASE + i))
    json.dump({str(BASE + i): it['name'] for i, it in enumerate(C)}, open('replay-map.json', 'w'), indent=0)
    print('serving', len(C), flush=True)
    await asyncio.Event().wait()

asyncio.run(main())
