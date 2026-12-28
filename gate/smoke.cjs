// Run against loopback Compose or an SSH tunnel to the trusted TLS ingress.
const assert = require('node:assert/strict');
const WS = require('ws');
const {once} = require('node:events');
const secret = require('node:fs').readFileSync('site_secret','utf8').trim();
const host = process.env.SITE_HOST || 'localhost:18085';
const tls = !!process.env.SITE_HOST;
const origin = 'https://' + host;
const options = {hostname:'127.0.0.1',port:tls ? 18443 : 18085, servername:host.split(':')[0],rejectUnauthorized:false};
function request(path, cookie, key) {
  return new Promise((resolve,reject)=>{
    const headers = {Host:host,Origin:origin};
    if (cookie) headers.Cookie = cookie;
    if (key) headers['Content-Type']='application/x-www-form-urlencoded';
    const req = require(tls?'https':'http').request({...options,path,headers,method:key?'POST':'GET'},res=>{
      let body='';
      res.on('data',d=>body+=d);
      res.on('end',()=>resolve({body,status:res.statusCode,headers:res.headers}));
    });
    req.on('error',reject);
    req.end(key ? new URLSearchParams({secret:key}).toString():undefined);
  });
}
function socket(cookie, from=origin){
  return new WS((tls?'wss':'ws')+'://127.0.0.1:'+options.port, {servername:options.servername,rejectUnauthorized:false,origin:from,headers:{Host:host,Cookie:cookie}});
}
async function send(ws,type,data,event){
  ws.send(JSON.stringify({type,data}));
  for (;;) {
    const [raw]=await once(ws,'message');
    const msg=JSON.parse(raw);
    if(msg.type===event)return msg;
  }
}
async function test(){
  for(const path of ['/','/api/rooms','/js/session-store.js','/qr?room=1234']){
    const r=await request(path);
    assert.equal(r.status,401);
    assert.match(r.headers['cache-control'],/no-store/);
  }
  assert.equal((await request('/',null,'incorrect')).status,401);
  assert.match(secret,/^(?=.*[A-Z])(?=.*[0-9])[A-Z0-9]{8}$/);
  const r=await request('/?room=1234',null,secret);
  assert.equal(r.status,303);
  assert.equal(r.headers.location,origin+'/?room=1234');
  const value=r.headers['set-cookie'][0];
  for(const flag of ['Secure','HttpOnly','SameSite=Lax','Max-Age=2592000'])assert(value.includes(flag));
  const cookie=value.split(';')[0];
  for(const path of ['/','/api/rooms','/js/session-store.js','/qr?room=1234']){
    const page=await request(path,cookie);
    assert.equal(page.status,200);
    assert.match(page.headers['cache-control'],/no-store/);
  }
  assert.equal(JSON.parse((await request('/api/share-url?room=1234',cookie)).body).url,origin+'/?room=1234');
  for(const path of ['/network-info','/api/debug/rooms'])assert.equal((await request(path,cookie)).status,404);
  await assert.rejects(once(socket(''),'open'),/401/);
  await assert.rejects(once(socket(cookie,'https://example.invalid'),'open'),/403/);
  const a=socket(cookie),b=socket(cookie);
  await Promise.all([once(a,'open'),once(b,'open')]);
  const {roomId}=await send(a,'create_room',{game:'reversi',lang:'en'},'room_created');
  assert(roomId);
  await send(b,'join_room',{roomId},'room_joined');
  for(const ws of [a,b])ws.send(JSON.stringify({type:'player_ready'}));
  await new Promise(resolve=>setTimeout(resolve,300));
  await send(a,'start_game',{},'game_started');
  a.close();b.close();
  console.log('Gate, invites, origin checks, two-player game start passed');
}
setTimeout(()=>{console.error('Smoke timeout');process.exit(1)},15000).unref();
test().catch(e=>{console.error(e.message);process.exit(1)});
