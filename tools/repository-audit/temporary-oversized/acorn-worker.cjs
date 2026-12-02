'use strict';
// Test-only parser worker. Never execute target source or import target modules.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {TextDecoder} = require('node:util');
const acorn = require(process.argv[2]);
const MAX_BYTES = 384*1024, MAX_TOKENS = 100000;
assert.equal(acorn.version,'8.15.0');
const digest=(kind,raw)=>createHash('sha256').update(kind+'\0'+raw,'utf8').digest('hex');
function parse(raw,ext){
  if(raw.length>MAX_BYTES)throw Error('BYTE_LIMIT');
  const src=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
  if(!Buffer.from(src,'utf8').equals(raw))throw Error('UTF8_ROUNDTRIP');
  let tokens,comments,mode;
  const modes=ext==='.mjs'?['module']:ext==='.cjs'?['script']:['module','script'];
  for(const m of modes){
    tokens=[];comments=[];
    try{
      acorn.parse(src,{ecmaVersion:'latest',sourceType:m,locations:true,allowHashBang:true,
        allowReturnOutsideFunction:ext==='.cjs',
        onToken:t=>{if(tokens.length>MAX_TOKENS)throw Error('TOKEN_LIMIT');tokens.push(t);},
        onComment:(_block,_text,start,end)=>comments.push([start,end])});
      mode=m;break;
    }catch(e){if(!(e instanceof SyntaxError))throw e;}
  }
  if(!mode)throw Error('PARSE_FAILED');
  const eof=tokens.filter(t=>t.type===acorn.tokTypes.eof);
  if(eof.length!==1||eof[0].start!==src.length||eof[0].end!==src.length)throw Error('EOF_MISMATCH');
  const intervals=[...tokens.filter(t=>t.end>t.start).map(t=>[t.start,t.end]),...comments].sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
  let pos=0;
  for(const [start,end] of intervals){
    if(start<pos||end<=start||end>src.length||! /^\s*$/.test(src.slice(pos,start)))throw Error('COVERAGE_GAP_OR_OVERLAP');
    pos=end;
  }
  if(! /^\s*$/.test(src.slice(pos)))throw Error('COVERAGE_TRAILING');
  const out=[];
  for(const t of tokens){
    if(t.type===acorn.tokTypes.eof||t.start===t.end)continue;
    const type=t.type.label;
    const s=digest(type,src.slice(t.start,t.end));
    const norm=type==='name'?digest('name',''):['num','string','regexp','template','invalidTemplate','privateId'].includes(type)?digest(type,''):s;
    const start=t.loc.start.line,end=t.loc.end.column===0&&t.loc.end.line>start?t.loc.end.line-1:t.loc.end.line;
    out.push([s,norm,start,end]);
  }
  if(out.length>MAX_TOKENS)throw Error('TOKEN_LIMIT');
  return {mode,tokens:out,coverage:'COMPLETE_TOKEN_AND_COMMENT_SPANS'};
}
function selftest(){
  const examples=[
    ["// comment\nconst x = /[a-z]+/u;\nconst y=x.test('abc');",'.js'],
    ['const x = '+String.fromCharCode(96)+'a3'+String.fromCharCode(96)+';\nexport {x};','.mjs'],
    ['const x=1/2;\nif(x) /ab/.test("x");','.js'],
    ['\ufeffconst x=1;\r\n// next\r\nconsole.log(x);','.js'],
    ['#!/usr/bin/env node\nreturn 2;','.cjs'],
    ['const x = '+String.fromCharCode(96)+String.fromCharCode(96)+';','.js']
  ];
  for(const [s,e] of examples)assert(parse(Buffer.from(s),e).tokens.length>0);
  assert.throws(()=>parse(Buffer.from('const = ;'),'.js'),/PARSE_FAILED/);
  assert.throws(()=>parse(Buffer.from([255]),'.js'));
  const a=parse(Buffer.from('const a = 123; // one'),'.js').tokens;
  const b=parse(Buffer.from('const b = 456; // two'),'.js').tokens;
  assert.notDeepEqual(a.map(x=>x[0]),b.map(x=>x[0]));
  assert.deepEqual(a.map(x=>x[1]),b.map(x=>x[1]));
  console.log('ACORN_SYNTHETIC_SELFTEST PASS 10 assertions');
}
if(process.argv[3]==='--selftest'){selftest();}
else{
  try{
    const raw=fs.readFileSync(0);
    const result=parse(raw,process.argv[3]);
    process.stdout.write(JSON.stringify(result));
  }catch(e){
    const known=new Set(['BYTE_LIMIT','UTF8_ROUNDTRIP','TOKEN_LIMIT','PARSE_FAILED','EOF_MISMATCH','COVERAGE_GAP_OR_OVERLAP','COVERAGE_TRAILING']);
    process.stdout.write(JSON.stringify({status:known.has(e.message)?e.message:'PARSER_BLOCKED'}));
    process.exitCode=2;
  }
}
