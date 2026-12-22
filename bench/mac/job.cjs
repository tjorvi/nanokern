const fs=require('fs'), cp=require('child_process'), path=require('path'), {performance:p}=require('perf_hooks')
const [mode,project,rounds='1',strategy='auto']=process.argv.slice(2)
const root=__dirname
process.chdir(project)
// One file I/O thread everywhere unless IO_THREADS=default leaves it to Node.
const threads=process.env.IO_THREADS==='default'?{}:{UV_THREADPOOL_SIZE:'1'}
const run=(cmd,...args)=>cp.execFileSync(cmd,args,{encoding:'utf8',env:{...process.env,GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_OPTIONAL_LOCKS:'0',CI:'true',...threads}})
const node=(...args)=>run(process.execPath,...args)
const write=fs.writeFileSync
const n=128
if(mode==='init'){
  write('.gitignore','node_modules\nout\n')
  write('tsconfig.json',JSON.stringify({compilerOptions:{incremental:true,skipLibCheck:true,types:[],target:'es2020',module:'commonjs',outDir:'out'}}))
  for(let i=0;i<n;i++)write('m'+i+'.ts','export const v:number = '+i+'; // BENCH_MARK\n')
  write('index.ts',Array.from({length:n},(_,i)=>'import {v as v'+i+'} from "./m'+i+'";').join('\n')+'\nconsole.log('+Array.from({length:n},(_,i)=>'v'+i).join('+')+');\n')
  run('git','init','-q','-b','main');run('git','add','.')
  run('git','-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','base')
  process.exit()
}
const start=p.now()
let rec={node:process.version}
const time=(k,f)=>{const t=p.now(),v=f();rec[k]=p.now()-t;return v}
const deps=path.join(root,'project/node_modules')
const compile=()=>node(path.join(deps,'typescript/bin/tsc'),'-p','.')
if(mode==='clean'||mode==='setup'){
 time('install',()=>node(path.join(root,'tool/bin/pnpm.cjs'),'install','--offline','--frozen-lockfile','--ignore-scripts','--store-dir',path.join(root,'store'),'--package-import-method='+strategy,'--reporter=silent'))
 rec.links=fs.statSync(path.join(deps,'typescript/lib/typescript.js')).nlink
 if(mode==='setup')process.exit()
}else compile()
for(let i=0;i<Number(rounds);i++){
 const t=p.now(),value=i%2?0:321
 write('m0.ts','export const v:number = '+value+'; // BENCH_MARK\n')
 if(mode==='loop'){
  if(time('status',()=>run('git','status','--porcelain')).trim()!==(value?'M m0.ts':''))throw Error('status')
  if(time('search',()=>run('git','grep','-l','BENCH_MARK','--','*.ts')).trim().split('\n').length!==n)throw Error('grep')
 }
 time('compile',compile)
 const answer=time('test',()=>node('out/index.js')).trim()
 if(answer!==String(n*(n-1)/2+value))throw Error('wrong sum '+answer)
 console.log('RESULT '+JSON.stringify({...rec,i,answer,ms:p.now()-(mode==='clean'?start:t)}))
}
