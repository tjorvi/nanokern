import json,random,sys,collections,statistics as st
from w import *
from concurrent.futures import ThreadPoolExecutor as E
W['install']='true'
I='export PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp IO_THREADS=1 GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/work/base/project; exec node /work/base/job.cjs clean /work/base/project 1 auto'
def go(w,m):
    img='install' if w=='install' else w; f=S+f'run-{uuid.uuid4().hex[:8]}.nfs'; env={**os.environ,'NANO_RA':m}
    cmd=I if w=='install' else P.replace('cd /src','cd /work')+W[w]
    t=time.time(); sp.run(['cp','-c',S+img+'.nfs',f],check=True)
    q=sp.run([B+'nano','--cpus','4',*(['--nanofs-no-prefetch'] if m=='off' else []),'--nanofs',f+':/:rw','--guest-tmpfs','/tmp',B+'kernel.bin','/usr/bin/python3','--','/linux/service/guest.py','/bin/sh','-c',cmd],stdout=sp.PIPE,stderr=sp.STDOUT,text=True,errors='replace',timeout=120,env=env)
    d=time.time()-t; c=memory.cached(f)>>20; os.unlink(f)
    return dict(s=d,cache=c,ok=q.returncode==0 and ('87434 drawn True' if w=='cad' else 'RESULT ') in q.stdout,tail=q.stdout[-300:])
if __name__=='__main__':
    modes,rounds,cases=sys.argv[1].split(','),int(sys.argv[2]),[x.split('x') for x in sys.argv[3].split(',')]
    d=collections.defaultdict(list)
    with open(sys.argv[4],'a') as out:
        for r in range(rounds):
            J=[(w,int(n),m) for w,n in cases for m in modes]; random.shuffle(J)
            for w,n,m in J:
                t=time.time()
                with E(n) as p: rs=list(p.map(lambda _:go(w,m),range(n)))
                x=dict(round=r,w=w,n=n,mode=m,wall=time.time()-t,runs=rs); out.write(json.dumps(x)+'\n'); out.flush(); d[w,n,m].append(x)
                for y in rs:
                    if not y['ok']: print('NOT OK',w,n,m,y)
    for w,n in cases:
        n=int(n); base=d[w,n,'off']
        for m in modes:
            v=d[w,n,m]; print(f"{w:8}x{n} {m:24} wall {st.median(x['wall'] for x in v):6.2f}  vs off {st.median(a['wall']/b['wall']-1 for a,b in zip(v,base)):+6.1%}  mean job {st.median(sum(y['s'] for y in a['runs'])/sum(y['s'] for y in b['runs'])-1 for a,b in zip(v,base)):+6.1%}  cache/VM {st.median(y['cache'] for x in v for y in x['runs'])}")
