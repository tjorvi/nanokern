import json,random
from w import *
L=['django','esbuild','ripgrep','redis','express','search','cad']
OK={'django':'Found 2100','esbuild':'0.25.0','ripgrep':'ripgrep 14.1.1','redis':'v=7.4.2','express':'1234 passing','search':'2630','cad':'87434 drawn True'}
with open('bench.jsonl','w') as out:
    for b in range(-1,5):
        J=[(w,m) for w in L for m in ('on','off','apple') if (w,m)!=('cad','apple')]; random.shuffle(J)
        for w,m in J:
            INFO.clear(); d,rc,o=apple(w) if m=='apple' else nano(w,['--nanofs-no-prefetch'] if m=='off' else [])
            out.write(json.dumps(dict(block=b,w=w,mode=m,s=d,ok=rc==0 and OK[w] in o,cache=INFO.get('cache'),python=INFO.get('python'),tail=o[-150:]))+'\n'); out.flush()
