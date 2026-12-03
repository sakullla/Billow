"""Measure only the child kernel. Each fresh run uses synthetic domains on loopback."""
import asyncio, contextlib, hashlib, json, pathlib, platform, re, resource, socket, sys, tempfile, time

binary, mode, output = sys.argv[1:4]
cycles, requests, interval = 60, 240, .04
async def close(w):
    w.close()
    with contextlib.suppress(OSError,ConnectionError): await w.wait_closed()

def spare():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        return s.getsockname()[1]

async def measure():
    receipts, exits, failures, health, samples, attempts = set(), {}, [], [], [], []
    duplicates = 0
    async def proxy(name,r,w):
        nonlocal duplicates
        try:
            _,count=await r.readexactly(2)
            await r.readexactly(count)
            w.write(bytes([5,0]))
            await w.drain()
            ver,cmd,_,atype=await r.readexactly(4)
            if ver!=5 or cmd!=1 or atype!=3: return
            dest=(await r.readexactly((await r.readexactly(1))[0])).decode()
            await r.readexactly(2)
            if not dest.endswith('.test'): return
            if dest=='health.soak.test':
                await asyncio.sleep(.001 if name=='A' else .03)
            w.write(bytes([5,0,0,1,127,0,0,1,0,0]))
            await w.drain()
            head=(await r.readuntil(b'\r\n\r\n')).decode()
            if dest=='health.soak.test':
                health.append(time.monotonic()-start)
                w.write(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
            else:
                rid=re.search(r'^X-Soak: (\d+)',head,re.M|re.I)[1]
                if rid in receipts: duplicates+=1
                receipts.add(rid)
                exits[name]=exits.get(name,0)+1
                body=rid.encode()
                w.write(f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode()+body)
            await w.drain()
        except (ConnectionError,asyncio.IncompleteReadError): pass
        finally: await close(w)
    servers=[await asyncio.start_server(lambda r,w:proxy('A',r,w),'127.0.0.1',0),await asyncio.start_server(lambda r,w:proxy('B',r,w),'127.0.0.1',0)]
    start=time.monotonic()
    with tempfile.TemporaryDirectory(prefix='billow-soak-') as tmp:
        folder=pathlib.Path(tmp)
        mixed=spare(); ctrl=spare()
        group='select' if mode=='fixed' else mode
        members='[B]' if mode=='fixed' else '[A,B]'
        cfg=folder/'config.yaml'
        cfg.write_text(f'mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{ctrl}\nmode: rule\nproxies:\n'+''.join(f'  - {{name: {name}, type: socks5, server: 127.0.0.1, port: {s.sockets[0].getsockname()[1]}}}\n' for name,s in zip("AB",servers))+f'proxy-groups:\n  - {{name: measured, type: {group}, proxies: {members}, url: http://health.soak.test/p, interval: 60, lazy: false}}\nrules:\n  - MATCH,measured\n')
        k=await asyncio.create_subprocess_exec(binary,str(cfg),'--port',str(mixed),cwd=tmp,stdout=-3,stderr=-3)
        async def sample(phase):
            cmd=await asyncio.create_subprocess_exec('ps','-o','rss=','-o','time=','-p',str(k.pid),stdout=-1)
            rss,cpu=(await cmd.communicate())[0].decode().split()
            elapsed=0.
            for unit in cpu.split(':'): elapsed=elapsed*60+float(unit)
            files=[p.stat().st_size for p in folder.rglob('*') if p.is_file() and p!=cfg]
            rr,ww=await asyncio.open_connection('127.0.0.1',ctrl)
            ww.write(b'GET /connections HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n');await ww.drain()
            await rr.readuntil(b'\r\n\r\n')
            body=await asyncio.wait_for(rr.read(),2)
            await close(ww)
            open_connections=len(json.loads(body).get('connections') or [])
            rows=0
            for snap in folder.rglob('history.json'):
                rows+=len(json.loads(snap.read_text())['rows'])
            samples.append({'openConnections':open_connections,'diskRows':rows,'phase':phase,'elapsed':round(time.monotonic()-start,2),'cpuSecs':elapsed,'rssBytes':int(rss)*1024,'stateBytes':sum(files),'stateFiles':len(files)})
        async def submit(rid):
            site_id = rid if rid < 40*requests else rid % (2*requests)
            destination=f'u{site_id}.s{site_id}.test' if site_id % 3 else f'login.s{site_id%21}.test'
            try:
                r,w=await asyncio.open_connection('127.0.0.1',mixed)
                try:
                    w.write(f'GET http://{destination}/ HTTP/1.1\r\nHost: {destination}\r\nX-Soak: {rid}\r\nConnection: close\r\n\r\n'.encode())
                    await w.drain()
                    h=await r.readuntil(b'\r\n\r\n')
                    if b'200 OK' not in h or await r.read()!=str(rid).encode(): raise ValueError('invalid reply')
                finally: await close(w)
            except Exception as e: failures.append([rid,repr(e)])
        try:
            for i in range(120):
                try:
                    _,w=await asyncio.open_connection('127.0.0.1',mixed); await close(w); break
                except OSError: await asyncio.sleep(.05)
            # The proxy and controller start independently. Begin the workload once both accept connections.
            for attempt in range(120):
                try:
                    _, writer = await asyncio.open_connection('127.0.0.1', ctrl)
                    await close(writer)
                    break
                except OSError:
                    if attempt == 119: raise
                    await asyncio.sleep(.05)
            await sample('ready'); await asyncio.sleep(12); await sample('idle')
            for cycle in range(cycles):
                for i in range(requests):
                    await asyncio.wait_for(submit(cycle*requests+i),2.)
                    await asyncio.sleep(interval)
                await sample('active'); await asyncio.sleep(6); await sample('quiet')
            await asyncio.sleep(12); await sample('end')
        finally:
            if k.returncode is None: k.terminate()
            await k.wait()
            for s in servers: s.close(); await s.wait_closed()
            pathlib.Path(output).write_text(json.dumps({'platform':platform.platform(),'policy':mode,'binarySha256':hashlib.sha256(pathlib.Path(binary).read_bytes()).hexdigest(),'fixtureSha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'workload':{'cycles':cycles,'perCycle':requests,'interval':interval,'expected':cycles*requests,'churnCycles':40,'repeatCycles':20,'churnUniqueDomains':6400,'repeatWindowRequests':480,'recurringSites':7,'activePauseSecs':6,'initialFinalIdleSecs':12},'samples':samples,'failures':failures,'receipts':len(receipts),'duplicateIds':duplicates,'receiptsByExit':exits,'healthProbeTimes':health},indent=2))
asyncio.run(measure())
