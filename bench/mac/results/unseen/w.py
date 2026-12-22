import subprocess as sp,time,os,sys,uuid
sys.dont_write_bytecode=True
S=os.path.dirname(os.path.abspath(__file__))+'/'; R=os.path.abspath(S+'../../../..')+'/'; B=R+'build/'
C='/opt/homebrew/opt/container/bin/container'
P='export PATH=/usr/local/go/bin:/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin HOME=/root RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo GOTOOLCHAIN=local GOFLAGS=-mod=mod GOPROXY=off GOPATH=/go; cd /src && '
W={
'django':'cd tests && python3 runtests.py utils_tests template_tests --parallel=1 2>&1 | tail -4; echo DONE',
'esbuild':'go build -o /esbuild ./cmd/esbuild && /esbuild --version && echo DONE',
'ripgrep':'cargo build --offline --locked 2>&1 | tail -2 && ./target/debug/rg --version | head -1 && echo DONE',
'redis':'make -j4 MALLOC=libc >/tmp/make.log 2>&1; ./src/redis-server --version | cut -c1-22 && echo DONE',
'redis1':'make MALLOC=libc OPTIMIZATION=-O0 >/tmp/make.log 2>&1; ./src/redis-server --version | cut -c1-22 && echo DONE',
'express':'node_modules/.bin/mocha --require test/support/env --reporter dot --check-leaks test/ test/acceptance/ 2>&1 | tail -30; echo DONE',
'search':'git -c safe.directory=/src status --short | wc -l; git -c safe.directory=/src log --stat --oneline -n 100 | wc -l; git -c safe.directory=/src grep -c def | wc -l; rg -c "class \\w+Field" | wc -l; echo DONE'}
IMG={'redis1':'redis','cad':'cad','search':'django'}
W['cad']='export PATH=/usr/local/bin:/usr/bin:/bin; freecad-python /work/plate.py; echo DONE'
sys.path.insert(0,R+'bench/mac'); import memory
INFO={}
import python_use
def nano(w,opts=(),cpus=4,name=None,timeout=240):
    i=IMG.get(w,w); f=S+f'run-{name or uuid.uuid4().hex[:8]}.nfs'
    t=time.time(); sp.run(['cp','-c',S+i+'.nfs',f],check=True)
    try:
      with python_use.count() as (env,python):
        q=sp.run([B+'nano','--cpus',str(cpus),*opts,'--nanofs',f+':/:rw',B+'kernel.bin','/usr/bin/python3','--','/linux/service/guest.py','/bin/sh','-c',(P.replace('cd /src','cd /work') if w=='cad' else P)+W[w]],stdout=sp.PIPE,stderr=sp.STDOUT,text=True,errors='replace',timeout=timeout,env=env)
        INFO['python']=python()
    except sp.TimeoutExpired as e: os.unlink(f); return time.time()-t,'TIMEOUT',(e.stdout or b'').decode(errors='replace')
    d=time.time()-t; INFO['cache']=memory.cached(f)>>20; os.unlink(f); return d,q.returncode,q.stdout
def apple(w,cpus=4,timeout=240):
    t=time.time(); q=sp.run([C,'run','--rm','--network','none','--cpus',str(cpus),'-m','4G','--name',(cn:='nku-'+uuid.uuid4().hex[:8]),'nkunseen-'+IMG.get(w,w)+':latest','/bin/sh','-c',P+W[w]],stdout=sp.PIPE,stderr=sp.STDOUT,text=True,errors='replace',timeout=timeout)
    return time.time()-t,q.returncode,q.stdout
