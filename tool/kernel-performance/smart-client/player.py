"""Loopback browser playback fixture. Binary, policy, MP4 input and JSON output are explicit."""
import asyncio, contextlib, hashlib, json, os, pathlib, platform, re, socket, sys, tempfile, time
from urllib.parse import parse_qs, urlsplit

BINARY, POLICY, MEDIA, OUTPUT = sys.argv[1:]
CHROME = os.environ.get('BILLOW_TEST_CHROME', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
video = pathlib.Path(MEDIA).read_bytes()
SITE = 'media.smart-player.test'
HEALTH = 'probe.smart-player.test'
REPEATS = 3

def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

def port(server):
    return server.sockets[0].getsockname()[1]

async def close_writer(writer):
    writer.close()
    with contextlib.suppress(OSError, ConnectionError):
        await writer.wait_closed()

async def main():
    receipts, results = [], []
    pending = {}
    async def proxy(exit, reader, writer):
        try:
            ver, count = await reader.readexactly(2)
            await reader.readexactly(count)
            writer.write(b'\x05\x00')
            await writer.drain()
            ver, cmd, _, atype = await reader.readexactly(4)
            if ver != 5 or cmd != 1 or atype != 3:
                return
            host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
            await reader.readexactly(2)
            if host not in (SITE, HEALTH):
                return
            if host == HEALTH:
                await asyncio.sleep(.002 if exit == 'A' else .035)
            writer.write(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
            await writer.drain()
            raw = (await reader.readuntil(b'\r\n\r\n')).decode('latin1')
            if host == HEALTH:
                writer.write(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
                await writer.drain()
                return
            req = urlsplit(raw.split()[1])
            row = {'exit': exit, 'path': req.path, 'query': req.query, 'range': None, 'bytes': 0}
            match = re.search(r'^range: bytes=(\d+)-(\d*)', raw, re.I | re.M)
            a, b = (int(match[1]), int(match[2]) if match[2] else len(video)-1) if match else (0, len(video)-1)
            if not 0 <= a <= b < len(video): return
            if match: row['range'] = [a,b]
            receipts.append(row)
            status = '206 Partial Content' if match else '200 OK'
            span = f'Content-Range: bytes {a}-{b}/{len(video)}\r\n' if match else ''
            writer.write((f'HTTP/1.1 {status}\r\nContent-Type: video/mp4\r\nAccept-Ranges: bytes\r\n{span}Content-Length: {b-a+1}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n').encode())
            for start in range(a,b+1,65536):
                block = video[start:min(start+65536,b+1)]
                writer.write(block)
                await writer.drain()
                row['bytes'] += len(block)
                if start + len(block) <= b:
                    await asyncio.sleep((.33 if exit=='A' else .007) if req.path == '/watch.mp4' else (.021 if exit=='A' else .002))
        except (ConnectionError, asyncio.IncompleteReadError, OSError): pass
        finally: await close_writer(writer)

    async def web(reader, writer):
        try:
            request = (await reader.readuntil(b'\r\n\r\n')).decode('latin1')
            print('web',request.splitlines()[0],flush=True)
            target = urlsplit(request.split()[1])
            key = parse_qs(target.query).get('id',[''])[0]
            if target.path == '/result' and key in pending:
                size = int(re.search(r'Content-Length:\s*(\d+)',request,re.I)[1])
                result = json.loads(await reader.readexactly(size))
                if not pending[key].done(): pending[key].set_result(result)
                body = b'ok'
            elif target.path == '/play' and key in pending:
                body = PAGE.replace('VIDEO',f'http://{SITE}/watch.mp4?id={key}').replace('REPORT','/result?id='+key).encode()
            else: body = b''
            writer.write(f'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode()+body)
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError): pass
        finally: await close_writer(writer)

    servers = [await asyncio.start_server(lambda r,w: proxy('A',r,w),'127.0.0.1',0),
               await asyncio.start_server(lambda r,w: proxy('B',r,w),'127.0.0.1',0),
               await asyncio.start_server(web,'127.0.0.1',0)]
    chrome_version = await asyncio.create_subprocess_exec(CHROME, '--version', stdout=-1)
    browser = (await chrome_version.communicate())[0].decode().strip()
    try:
        for round_id in range(REPEATS):
            with tempfile.TemporaryDirectory(prefix='billow-player-') as tmp:
                mixed, controller = free_port(), free_port()
                group = 'select' if POLICY=='fixed' else POLICY
                members = '[B]' if POLICY=='fixed' else '[A,B]'
                cfg = pathlib.Path(tmp) / 'player.yaml'
                cfg.write_text(f'mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{controller}\nmode: rule\nproxies:\n'
                    + ''.join(f'  - {{name: {name}, type: socks5, server: 127.0.0.1, port: {port(s)}}}\n' for name,s in zip("AB",servers))
                    + f'proxy-groups:\n  - {{name: Movie, type: {group}, proxies: {members}, url: http://{HEALTH}/check, interval: 3600, lazy: false}}\nrules:\n  - MATCH,Movie\n')
                kernel = await asyncio.create_subprocess_exec(BINARY,str(cfg),'--port',str(mixed), cwd=tmp, stdout=-3,stderr=-3)
                try:
                    for attempt in range(100):
                        try:
                            _,w = await asyncio.open_connection('127.0.0.1',mixed)
                            await close_writer(w)
                            break
                        except OSError: await asyncio.sleep(.05)
                    await asyncio.sleep(.4)
                    for state in ('cold','after_8_downloads'):
                        if state!='cold':
                            for index in range(8):
                                r,w=await asyncio.open_connection('127.0.0.1',mixed)
                                w.write(f'GET http://{SITE}/warm.mp4?id={round_id}-{index} HTTP/1.1\r\nHost: {SITE}\r\nConnection: close\r\n\r\n'.encode())
                                await w.drain()
                                head=await r.readuntil(b'\r\n\r\n')
                                content=await asyncio.wait_for(r.read(),5)
                                assert b'200 OK' in head and content==video,(head,len(content))
                                await close_writer(w)
                        key=f'{round_id}-{state}'
                        future = pending[key] = asyncio.get_running_loop().create_future()
                        browser_proc = await asyncio.create_subprocess_exec(CHROME,'--headless=new','--no-first-run','--disable-background-networking','--disable-sync','--disable-component-update','--disable-extensions','--disable-gpu','--no-default-browser-check','--autoplay-policy=no-user-gesture-required','--user-data-dir='+tmp+'/'+state,'--proxy-server=http://127.0.0.1:'+str(mixed),'--proxy-bypass-list=127.0.0.1;localhost',f'http://127.0.0.1:{port(servers[2])}/play?id={key}', stdout=-3,stderr=sys.stderr)
                        try:
                            result=await asyncio.wait_for(future,35)
                            results.append({'round': round_id, 'state':state, **result})
                            print(POLICY,round_id,state,result['outcome'],result.get('startupMs'),result.get('stallMs'),flush=True)
                        finally:
                            if browser_proc.returncode is None: browser_proc.terminate()
                            await browser_proc.wait()
                finally:
                    if kernel.returncode is None: kernel.terminate()
                    await kernel.wait()
    finally:
        for s in servers: s.close(); await s.wait_closed()
        pathlib.Path(OUTPUT).write_text(json.dumps({'policy':POLICY,'rounds':REPEATS,'binarySha256':hashlib.sha256(pathlib.Path(BINARY).read_bytes()).hexdigest(),'mediaSha256':hashlib.sha256(video).hexdigest(),'fixtureSha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'platform':platform.platform(),'browser':browser,'results':results,'origin':receipts},indent=2))

PAGE = """<!doctype html><meta charset=utf-8><video muted playsinline></video><script>
const v=document.querySelector('video'), start=performance.now(), events=[];
let first=null,pause=null,stall=0,done=false;
for(const name of ['waiting','stalled','playing','ended','error','seeking']) v.addEventListener(name,()=>{
 const t=performance.now()-start;events.push({event:name,t,position:v.currentTime});
 if(name==='playing'){if(first===null)first=t;else if(pause!==null){stall+=t-pause;pause=null}}
 if(name==='waiting'&&first!==null&&pause===null)pause=t;
 if(name==='ended'||name==='error')report(name);
});
function report(outcome){if(done)return;done=true;fetch('REPORT',{method:'POST',body:JSON.stringify({outcome,startupMs:first,stallMs:stall,playedSeconds:v.currentTime,duration:v.duration,decodedFrames:v.getVideoPlaybackQuality().totalVideoFrames,events})})}
v.src='VIDEO';v.play().catch(()=>report('playRejected'));setTimeout(()=>report('timeout'),30000)
</script>"""
asyncio.run(main())
