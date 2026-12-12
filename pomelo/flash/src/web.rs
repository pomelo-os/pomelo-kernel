// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Browser interface: a tiny HTTP server on 127.0.0.1 that drives the same code as the command line.
//! Protection against other web pages and other local users: loopback only, a random token (in the URL printed at
//! start, sent as X-Token afterwards), a Host header check (DNS rebinding), and POST bodies must be application/json
//! (which a foreign page cannot send without a CORS preflight that this server never allows).
use crate::json::{self, esc, Json};
use crate::{disks, esp, human, mounted_on, EspOpts, WriteOpts};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Job { running: bool, state: String, done: u64, total: Option<u64>, log: Vec<String> }
type Shared = Arc<Mutex<Job>>;

fn random_token() -> String {
    let mut b = [0u8; 16];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("no /dev/urandom");
    crate::sha256::hex(&b)
}

pub static ALLOW_FILE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn serve(port: u16, allow_file: bool) {
    ALLOW_FILE.store(allow_file, std::sync::atomic::Ordering::SeqCst);
    let l = TcpListener::bind(("127.0.0.1", port)).expect("cannot listen on 127.0.0.1");
    let port = l.local_addr().unwrap().port();
    let token = random_token();
    println!("pomelo-flash browser interface: http://127.0.0.1:{port}/?t={token}");
    println!("Open that address in a browser on this computer.  Writing a disk needs permission on the device (usually root).");
    let job: Shared = Arc::new(Mutex::new(Job { state: "idle".into(), ..Default::default() }));
    for s in l.incoming().flatten() {
        let (job, token) = (job.clone(), token.clone());
        std::thread::spawn(move || { let _ = handle(s, port, &token, &job); });
    }
}

struct Req { method: String, path: String, query: String, host: String, token_hdr: String, ctype: String, body: Vec<u8> }

fn read_req(s: &mut TcpStream) -> Option<Req> {
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut buf = Vec::new(); let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break i; }
        if buf.len() > 16384 { return None; }
        let n = s.read(&mut tmp).ok()?; if n == 0 { return None; }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut rl = lines.next()?.split(' ');
    let (method, target) = (rl.next()?.to_string(), rl.next()?.to_string());
    let (path, query) = target.split_once('?').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((target.clone(), String::new()));
    let (mut host, mut token_hdr, mut ctype, mut clen) = (String::new(), String::new(), String::new(), 0usize);
    for l in lines { if let Some((k, v)) = l.split_once(':') { let v = v.trim().to_string(); match k.to_ascii_lowercase().as_str() { "host" => host = v, "x-token" => token_hdr = v, "content-type" => ctype = v, "content-length" => clen = v.parse().ok()?, _ => {} } } }
    if clen > 65536 { return None; }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < clen { let n = s.read(&mut tmp).ok()?; if n == 0 { return None; } body.extend_from_slice(&tmp[..n]); }
    body.truncate(clen);
    Some(Req { method, path, query, host, token_hdr, ctype, body })
}

fn respond(s: &mut TcpStream, code: u16, ctype: &str, body: &str) -> std::io::Result<()> {
    let reason = match code { 200 => "OK", 400 => "Bad Request", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", _ => "Error" };
    write!(s, "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n", body.len())?;
    s.write_all(body.as_bytes())
}

fn query_token(q: &str) -> &str { q.split('&').find_map(|p| p.strip_prefix("t=")).unwrap_or("") }

fn handle(mut s: TcpStream, port: u16, token: &str, job: &Shared) -> std::io::Result<()> {
    let Some(r) = read_req(&mut s) else { return respond(&mut s, 400, "text/plain", "bad request") };
    if r.host != format!("127.0.0.1:{port}") && r.host != format!("localhost:{port}") { return respond(&mut s, 403, "text/plain", "bad host"); }
    let tok = if r.token_hdr.is_empty() { query_token(&r.query) } else { r.token_hdr.as_str() };
    if tok != token { return respond(&mut s, 403, "text/plain", "missing or wrong token"); }
    if r.method == "POST" && !r.ctype.starts_with("application/json") { return respond(&mut s, 403, "text/plain", "json only"); }
    match (r.method.as_str(), r.path.as_str()) {
        ("GET", "/") => respond(&mut s, 200, "text/html; charset=utf-8", &PAGE.replace("@@TOKEN@@", token)),
        ("GET", "/api/disks") => {
            let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
            let items: Vec<String> = disks().iter().map(|d| format!("{{\"name\":{},\"size\":{},\"human\":{},\"removable\":{},\"model\":{},\"mounted\":{}}}", esc(&d.name), d.size, esc(&human(d.size)), d.removable, esc(&d.model), mounted_on(&d.name, &mounts).len() > 0)).collect();
            respond(&mut s, 200, "application/json", &format!("[{}]", items.join(",")))
        }
        ("GET", "/api/ports") => {
            let mut v: Vec<String> = fs::read_dir("/dev").map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.starts_with("ttyUSB") || n.starts_with("ttyACM")).map(|n| format!("/dev/{n}")).collect()).unwrap_or_default();
            v.sort();
            respond(&mut s, 200, "application/json", &format!("[{}]", v.iter().map(|x| esc(x)).collect::<Vec<_>>().join(",")))
        }
        ("GET", "/api/files") => {
            let dir = r.query.split('&').find_map(|p| p.strip_prefix("dir=")).map(urldecode).filter(|d| !d.is_empty()).unwrap_or_else(|| std::env::var("HOME").unwrap_or("/".into()));
            let mut ents: Vec<(bool, String)> = fs::read_dir(&dir).map(|rd| rd.flatten().filter_map(|e| { let n = e.file_name().to_string_lossy().to_string(); if n.starts_with('.') { return None; } let isdir = e.path().is_dir(); let ok = isdir || [".img", ".iso", ".gz", ".xz", ".bin", ".raw"].iter().any(|x| n.ends_with(x)); ok.then_some((isdir, n)) }).collect()).unwrap_or_default();
            ents.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            let items: Vec<String> = ents.iter().map(|(d, n)| format!("{{\"dir\":{d},\"name\":{}}}", esc(n))).collect();
            respond(&mut s, 200, "application/json", &format!("{{\"dir\":{},\"entries\":[{}]}}", esc(&dir), items.join(",")))
        }
        ("GET", "/api/job") => {
            let j = job.lock().unwrap();
            let total = j.total.map(|t| t.to_string()).unwrap_or("null".into());
            respond(&mut s, 200, "application/json", &format!("{{\"running\":{},\"state\":{},\"done\":{},\"total\":{},\"log\":[{}]}}", j.running, esc(&j.state), j.done, total, j.log.iter().map(|x| esc(x)).collect::<Vec<_>>().join(",")))
        }
        ("POST", "/api/write") | ("POST", "/api/esp") => {
            let Some(j) = std::str::from_utf8(&r.body).ok().and_then(json::parse) else { return respond(&mut s, 400, "text/plain", "bad json") };
            { let mut g = job.lock().unwrap(); if g.running { return respond(&mut s, 409, "text/plain", "a job is already running"); } *g = Job { running: true, state: "running".into(), ..Default::default() }; }
            let work: Result<Box<dyn FnOnce(&mut dyn FnMut(&str), &mut dyn FnMut(u64, Option<u64>)) -> Result<(), String> + Send>, String> = if r.path == "/api/write" { build_write(&j) } else { build_esp(&j) };
            match work {
                Err(m) => { *job.lock().unwrap() = Job { state: "error".into(), log: vec![m.clone()], ..Default::default() }; respond(&mut s, 400, "text/plain", &m) }
                Ok(f) => {
                    let job2 = job.clone();
                    std::thread::spawn(move || {
                        let (a, b) = (job2.clone(), job2.clone());
                        let r = f(&mut |m| a.lock().unwrap().log.push(m.to_string()), &mut |d, t| { let mut g = b.lock().unwrap(); g.done = d; g.total = t; });
                        let mut g = job2.lock().unwrap(); g.running = false;
                        match r { Ok(()) => g.state = "done".into(), Err(m) => { g.state = "error".into(); g.log.push(m); } }
                    });
                    respond(&mut s, 200, "application/json", "{\"ok\":true}")
                }
            }
        }
        _ => respond(&mut s, 404, "text/plain", "not found"),
    }
}

type Work = Box<dyn FnOnce(&mut dyn FnMut(&str), &mut dyn FnMut(u64, Option<u64>)) -> Result<(), String> + Send>;

fn build_write(j: &Json) -> Result<Work, String> {
    let image = j.get("image").and_then(Json::str).ok_or("image missing")?.to_string();
    let device = j.get("device").and_then(Json::str).ok_or("device missing")?.to_string();
    let confirm = j.get("confirm").and_then(Json::str).ok_or("type the device name to confirm")?.to_string();
    if confirm.is_empty() { return Err("type the device name to confirm".into()); }
    let o = WriteOpts { allow_file: ALLOW_FILE.load(std::sync::atomic::Ordering::SeqCst), confirm: Some(confirm), allow_fixed: j.get("allow_fixed").and_then(Json::bool).unwrap_or(false), ..Default::default() };
    Ok(Box::new(move |say, prog| crate::write_image(&image, &device, &o, say, prog)))
}

fn build_esp(j: &Json) -> Result<Work, String> {
    let port = j.get("port").and_then(Json::str).ok_or("port missing")?.to_string();
    if !port.starts_with("/dev/tty") { return Err("port must be a /dev/tty* device".into()); }
    let mut items = Vec::new();
    for it in j.get("items").and_then(Json::arr).ok_or("items missing")? {
        let a = it.get("addr").and_then(Json::str).and_then(crate::parse_addr).ok_or("bad address")?;
        items.push((a, it.get("file").and_then(Json::str).ok_or("file missing")?.to_string()));
    }
    if items.is_empty() { return Err("no files".into()); }
    let reset = match j.get("reset").and_then(Json::str) { Some("usbjtag") => esp::Reset::UsbJtag, Some("none") => esp::Reset::None, _ => esp::Reset::Classic };
    let o = EspOpts { port, baud: j.get("baud").and_then(Json::num).unwrap_or(115200.0) as u32, reset, flash_mb: j.get("flash_mb").and_then(Json::num).unwrap_or(16.0) as u32, reboot: true, items };
    Ok(Box::new(move |say, prog| crate::esp_flash(&o, say, prog)))
}

fn urldecode(s: &str) -> String {
    let b = s.as_bytes(); let mut o = Vec::new(); let mut i = 0;
    while i < b.len() { if b[i] == b'%' && i + 2 < b.len() + 0 && i + 2 <= b.len() - 1 { if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) { o.push(v); i += 3; continue; } } o.push(if b[i] == b'+' { b' ' } else { b[i] }); i += 1; }
    String::from_utf8_lossy(&o).to_string()
}

const PAGE: &str = r##"<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>pomelo-flash</title>
<style>body{font:15px system-ui,sans-serif;max-width:760px;margin:24px auto;padding:0 14px;color:#222}h1{font-size:20px}fieldset{margin:14px 0;border:1px solid #bbb;border-radius:8px}legend{font-weight:600}
select,input,button{font:inherit;padding:6px 8px;margin:3px 0}input[type=text]{width:100%;box-sizing:border-box}button{cursor:pointer}.warn{color:#b00020}.row{display:flex;gap:8px;align-items:center}
progress{width:100%;height:18px}pre{background:#f4f4f4;padding:8px;border-radius:6px;max-height:220px;overflow:auto;white-space:pre-wrap}ul.f{list-style:none;padding:0;max-height:150px;overflow:auto;border:1px solid #ddd;border-radius:6px;margin:4px 0}ul.f li{padding:3px 8px;cursor:pointer}ul.f li:hover{background:#eef}</style></head><body>
<h1>pomelo-flash 燒入工具</h1>
<fieldset><legend>寫入 SD 卡 / USB 隨身碟</legend>
<div>映像檔(.img .iso,可為 .gz .xz 壓縮檔):</div><input type="text" id="img" placeholder="/home/你/Downloads/pomelo.img.xz">
<div class="row"><button onclick="up()">上一層</button><span id="cwd"></span></div><ul class="f" id="files"></ul>
<div>目標磁碟:<button onclick="loadDisks()">重新整理</button></div><select id="dev"></select>
<div>為了避免寫錯,請輸入磁碟名稱(例如 sdb)確認:</div><input type="text" id="conf" placeholder="sdb">
<div class="warn">會清除該磁碟上的所有資料。只列出磁碟;系統碟(不可移除)會被拒絕。</div>
<button onclick="writeDisk()">開始寫入並驗證</button></fieldset>
<fieldset><legend>燒錄 ESP32(序列埠)</legend>
<div>序列埠:<button onclick="loadPorts()">重新整理</button></div><select id="port"></select>
<div class="row"><span>速率</span><select id="baud"><option>115200</option><option selected>460800</option><option>921600</option></select><span>重置方式</span><select id="reset"><option value="classic">classic(UART 轉接)</option><option value="usbjtag">usbjtag(原生 USB)</option><option value="none">none(手動進入下載模式)</option></select></div>
<div>位址與檔案(每行「位址 檔案」,例如 <code>0x2000 /path/bootloader.bin</code>):</div><textarea id="items" rows="4" style="width:100%;box-sizing:border-box"></textarea>
<button onclick="writeEsp()">開始燒錄</button><div class="warn">此協定尚未在真正的晶片上驗證,第一次請用備用板子。</div></fieldset>
<progress id="bar" value="0" max="100"></progress><div id="pct"></div><pre id="log"></pre>
<script>
const T="@@TOKEN@@";let cwd="";
async function api(p,o){o=o||{};o.headers=Object.assign({"X-Token":T},o.headers||{});const r=await fetch(p,o);const t=await r.text();if(!r.ok)throw new Error(t);return t?JSON.parse(t):null}
function post(p,b){return api(p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)})}
async function loadDisks(){const d=await api("/api/disks"),s=document.getElementById("dev");s.innerHTML="";for(const x of d){const o=document.createElement("option");o.value="/dev/"+x.name;o.textContent="/dev/"+x.name+"  "+x.human+"  "+x.model+(x.removable?"":"  [不可移除]")+(x.mounted?"  [已掛載]":"");s.appendChild(o)}}
async function loadPorts(){const d=await api("/api/ports"),s=document.getElementById("port");s.innerHTML="";for(const x of d){const o=document.createElement("option");o.value=o.textContent=x;s.appendChild(o)}}
async function ls(dir){const r=await api("/api/files?dir="+encodeURIComponent(dir||""));cwd=r.dir;document.getElementById("cwd").textContent=cwd;const u=document.getElementById("files");u.innerHTML="";for(const e of r.entries){const li=document.createElement("li");li.textContent=(e.dir?"📁 ":"💽 ")+e.name;li.onclick=()=>{const p=cwd.replace(/\/$/,"")+"/"+e.name;if(e.dir)ls(p);else document.getElementById("img").value=p};u.appendChild(li)}}
function up(){ls(cwd.replace(/\/[^\/]*\/?$/,"")||"/")}
function start(p,b){document.getElementById("log").textContent="";post(p,b).then(poll).catch(e=>{document.getElementById("log").textContent="錯誤:"+e.message})}
function writeDisk(){start("/api/write",{image:img.value,device:dev.value,confirm:conf.value})}
function writeEsp(){const it=items.value.split("\n").map(l=>l.trim()).filter(Boolean).map(l=>{const i=l.search(/\s/);return{addr:l.slice(0,i),file:l.slice(i).trim()}});start("/api/esp",{port:port.value,baud:+baud.value,reset:reset.value,items:it})}
async function poll(){const j=await api("/api/job");const b=document.getElementById("bar");if(j.total){b.max=j.total;b.value=j.done;pct.textContent=Math.floor(j.done*100/j.total)+"%"}else{b.removeAttribute("value");pct.textContent=(j.done>>20)+" MiB"}
document.getElementById("log").textContent=j.log.join("\n");if(j.running)setTimeout(poll,400);else{pct.textContent=j.state==="done"?"完成":"失敗";if(j.state==="done"){b.max=1;b.value=1}}}
loadDisks();loadPorts();ls("");
</script></body></html>"##;
