// Independent CJ1/1 writer for typed W0 data. stdin receives transport JSON.
const fs = require('node:fs');
const raw = JSON.parse(fs.readFileSync(0, 'utf8'));
const ops = require('../catalog/operations.json').operations;
function cmp(a,b) { return Buffer.compare(Buffer.from(a), Buffer.from(b)); }
function emit(v, role='') {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) {
    let a = [...v], key;
    if (['imports','exports','definitions','blocks','records','modules'].includes(role)) key=x=>x.id;
    if (['ports','requires','ensures','effects'].includes(role)) key=x=>emit(x);
    if (role==='regions') key=x=>x.formal ?? x;
    if (role==='identities') key=x=>x.module+'\0'+(x.def ?? '');
    if (role==='parents' && a.length) a=[a[0], ...a.slice(1).sort(cmp)];
    if (role==='locks') key=x=>x.dependency;
    if (role==='cases') key=x=>x.tag;
    if (role==='mappings') key=x=>x.from;
    if (role==='fields' && a.length && 'field' in a[0]) key=x=>x.field;
    if(key) a.sort((x,y)=>cmp(key(x),key(y)));
    return '['+a.map(x=>emit(x)).join(',')+']';
  }
  return '{'+Object.keys(v).sort(cmp).map(k=>{
    let val;
    if(k==='args' && v.op) {
      const sig=ops.find(x=>x.opID===v.op).wire;
      val='['+v.args.map((x,i)=>emit(x,sig[i])).join(',')+']';
    } else val=emit(v[k],k);
    return JSON.stringify(k)+':'+val;
  }).join(',')+'}';
}
process.stdout.write(emit(raw));
