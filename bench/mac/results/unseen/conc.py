import json,random,threading,re
from w import *
import w as W_
from concurrent.futures import ThreadPoolExecutor as E
OK={'django':'Found 2100','ripgrep':'ripgrep 14.1.1','express':'1234 passing','search':'2630','cad':'87434 drawn True'}
MIX=['ripgrep','search','django','express']
def pressure(): return int(sp.run(['sysctl','-n','vm.swapusage'],capture_output=True,text=True).stdout.split('used = ')[1].split('.')[0])
with open('conc.jsonl','w') as out:
    for r in range(4):
        J=[(k,n,m) for k in('mix','cad') for n in(4,8) for m in('on','off','apple') if (k,m)!=('cad','apple')]; random.shuffle(J)
        for k,n,m in J:
            jobs=(MIX if k=='mix' else ['cad']*4)*(n//4); sw=pressure()
            t=time.time()
            def one(w):
                d,rc,o=apple(w) if m=='apple' else nano(w,['--nanofs-no-prefetch'] if m=='off' else [])
                return dict(w=w,s=d,ok=rc==0 and OK[w] in o,rc=rc,tail='' if rc==0 and OK[w] in o else o[-300:])
            with E(n) as p: rs=list(p.map(one,jobs))
            out.write(json.dumps(dict(round=r,kind=k,n=n,mode=m,wall=time.time()-t,swap=pressure()-sw,runs=rs))+'\n'); out.flush()
