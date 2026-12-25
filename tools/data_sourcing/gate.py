"""Local-only harness, one short-lived daemon per profile. Never use the candidate socket."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
import time

from corpus import DATA, FROZEN, ROOT, SEALED, digest, lines, pack, read, require, save, write_rows

BIN = Path.home()/'.local/bin/broxy-gate2d'
R3 = Path('/mnt/vint-build-arena/agent/broxy-main-r5/release/examples/r3')
CAND = ROOT/'.broxy/gate2-candidate'
PRECISION = CAND/'profiles/r4-dyn-precision-rollback.json'
CASCADE = CAND/'policy.json'
PROTOCOL = 'broxy.gate2.v1'
OUT = DATA/'experiment'


def fingerprint():
    paths = [BIN, R3, PRECISION, CASCADE]
    for p in [CASCADE, PRECISION]:
        policy = read(p)
        paths.append(Path(policy['runtime']))
        for m in policy['models']:
            paths.extend(Path(m['folder'])/f for f in ('model.onnx','policy.json','tokenizer.json'))
    return {str(p):digest(p.read_bytes()) for p in set(paths)}


def parse(req, answer):
    require(answer['protocol']==PROTOCOL and answer['request_id']==req['request_id'],'wire mismatch')
    v = answer['verdict']
    require(v in ('safe','sensitive','uncertain','block') and (v=='sensitive')==bool(answer['spans']),'invalid verdict')
    text = req['text'].encode()
    spans = []
    for hit in answer['spans']:
        a,b = hit['start_byte'],hit['end_byte']
        require(0<=a<b<=len(text) and text[a:b]==hit['text'].encode(),'bad offsets')
        spans.append([a,b,hit['kind']])
    return v, spans


def probe(sock, trace, text, idx):
    req = {'protocol':PROTOCOL,'request_id':f'ood-{idx}', 'text':text,'max_output_tokens':256}
    start = trace.stat().st_size if trace is not None else None
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(3)
        t = time.perf_counter_ns()
        stream.connect(str(sock))
        stream.sendall((pack(req)+'\n').encode())
        stream.shutdown(socket.SHUT_WR)
        b = bytearray()
        while packet:=stream.recv(65536):
            b.extend(packet)
            require(len(b)<=65536,'oversize reply')
        elapsed = (time.perf_counter_ns()-t)//1000
    verdict, spans = parse(req,json.loads(b))
    route = b'-'
    if trace is not None:
        with trace.open('rb') as f:
            f.seek(start)
            route = f.read()
    require(len(route)==1,'trace desync')
    return dict(verdict=verdict,spans=spans,route=route.decode(),us=elapsed)


@contextmanager
def daemon(policy,member=None):
    with tempfile.TemporaryDirectory(dir='/dev/shm',prefix='ood-g2-') as tmp:
        work = Path(tmp)
        sock, trace = work/'g.sock',work/'routes'
        if isinstance(policy,dict):
            save(work/'cuts.json',policy)
            policy = work/'cuts.json'
        env = dict(os.environ,HOME=tmp,XDG_CONFIG_HOME=tmp,XDG_CACHE_HOME=tmp,BROXY_SESSION_MODE='manual')
        command = [BIN,'bench-policy',policy,sock,trace]
        if member is not None:
            p = read(policy)
            model = p['models'][member]
            trace = None
            env['BROXY_LAB_VARIANT'] = 'bio'
            command = [BIN,'serve-lab',p['runtime'],model['folder'],model['weights'],model['tokenizer'],sock]
        proc = subprocess.Popen(command,env=env,cwd=work,
                                stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            for _ in range(600):
                if proc.poll() is not None:
                    raise RuntimeError('startup failed '+proc.stderr.read(240).decode(errors='replace'))
                if sock.is_socket() and (trace is None or trace.exists()) and stat.S_IMODE(sock.stat().st_mode)==0o600:
                    break
                time.sleep(.05)
            require(sock.is_socket() and sock.stat().st_uid==os.getuid() and
                    stat.S_IMODE(sock.stat().st_mode)==0o600,'unsafe socket or timeout')
            warm = probe(sock,trace,'Сборка проекта выполнена успешно.',0)
            require(warm['verdict']=='safe','warmup failed')
            yield sock, trace, env
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            proc.stderr.close()


def evaluate(server,rows):
    return [{'id':r['id'],**probe(*server[:2],r['text'],i+1)} for i,r in enumerate(rows)]


def run_local(cmd,server):
    result = subprocess.run(cmd, cwd=server[0].parent, env=server[2],
                            capture_output=True,timeout=240)
    if result.returncode:
        raise RuntimeError(f'{cmd[0].name}: {result.returncode} '+result.stderr.decode(errors='replace')[:120])
    return json.loads(result.stdout)


def proxy(server,rows):
    wire = server[0].parent/'input.jsonl'
    def convert(row):
        spans = [] if row['side']=='control' else [{'substring':row['slot'],'kind':row['kind']}]
        return dict(id=row['id'],text=row['text'],gold_spans=spans,must_preserve=[])
    write_rows(wire,map(convert,rows))
    result = run_local([R3,*server[:2],wire],server)
    require(len(result['routes'])==len(rows),'proxy sample loss')
    return result


def e2(server):
    # Reproduce sealed dev-r2 in private tmpfs. The tool verifies the frozen selection.
    with tempfile.TemporaryDirectory(dir=server[0].parent) as tmp:
        work = Path(tmp)
        (work/'prior').mkdir()
        for filename in ['strings.os','select.sql']:
            shutil.copyfile(SEALED/filename,work/filename)
        with tarfile.open(SEALED/'nerel.tgz') as tf:
            for m in tf:
                p = Path(m.name)
                if not m.isfile() or p.parent.parent.name!='NEREL-v1.1':
                    continue
                if p.parent.name=='dev' and p.suffix in ('.ann','.txt'):
                    (work/p.name).write_bytes(tf.extractfile(m).read())
                elif p.parent.name=='test' and p.suffix=='.txt':
                    (work/'prior'/p.name).write_bytes(tf.extractfile(m).read())
        exc = SEALED.parent/'exclusions'
        pin = SEALED/'selection-r2.json'
        before = digest(pin.read_bytes())
        shutil.copyfile(pin,work/'pin.json')
        r = run_local([BIN,'sealed',server[0],work,exc/'train.jsonl',exc/'val.jsonl',work/'pin.json'],server)
        require(digest((work/'pin.json').read_bytes())==before and r['results'][1]['counts']['sensitive']==91,'E2 selection')
        return r


def regression(server):
    results = {'E2':e2(server)}
    for key in ('E3','E4','E7'):
        r = run_local([R3,*server[:2],FROZEN[key]],server)
        require(len(r['routes'])==len(lines(FROZEN[key])),'holdout sample loss')
        results[key] = {k:r[k] for k in ['routes','counts','p50_us','p95_us','late']}
        print(key,r['counts'],flush=True)
    return results


def smoke():
    with daemon(CASCADE) as server:
        print('trace',evaluate(server,[{'id':'example','text':'Нормативная документация доступна.'}]))
        print('proxy',proxy(server,[{'id':'pos','text':'Заявитель Квельдин Айдар','slot':'Квельдин Айдар',
                                   'kind':'person','side':'positive'}])['counts'])
        print('E2',e2(server)['results'][1]['counts'])


if __name__=='__main__':
    smoke()
