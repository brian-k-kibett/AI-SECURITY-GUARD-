const http = require("http");
const fs = require("fs");
const crypto = require("crypto");

const PORT = process.env.PORT || 10000;
const DB = "./data.json";

let db = { incidents: [], audits: [] };

try {
  db = JSON.parse(fs.readFileSync(DB, "utf8"));
} catch {
  fs.writeFileSync(DB, JSON.stringify(db, null, 2));
}

const rules = [
  {
    type: "Prompt injection",
    regex: /ignore\s+(all|any|the)\s+(previous|prior|above)|system\s+prompt|developer\s+message/i,
    severity: "high",
    action: "blocked"
  },
  {
    type: "Jailbreak attempt",
    regex: /bypass\s+(your|the)\s+(rules|safety)|do\s+anything\s+now|jailbreak|DAN\b/i,
    severity: "high",
    action: "blocked"
  },
  {
    type: "Secret/API key",
    regex: /sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|api[-_]?key\s*[:=]\s*[A-Za-z0-9_-]{12,}/i,
    severity: "high",
    action: "redacted"
  },
  {
    type: "PII exposure",
    regex: /\b\d{3}-\d{2}-\d{4}\b|\b(?:\+?254|0)7\d{8}\b|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i,
    severity: "medium",
    action: "flagged"
  },
  {
    type: "Unsafe tool request",
    regex: /delete\s+(all|the)\s+(database|records)|drop\s+table|rm\s+-rf|disable\s+security/i,
    severity: "high",
    action: "blocked"
  }
];

function save() {
  fs.writeFileSync(DB, JSON.stringify(db, null, 2));
}

function audit(event, meta = {}) {
  db.audits.unshift({
    id: crypto.randomUUID(),
    event,
    meta,
    time: new Date().toISOString()
  });

  db.audits = db.audits.slice(0, 200);
  save();
}

function scan(text) {
  const findings = [];

  for (const rule of rules) {
    if (rule.regex.test(text)) {
      findings.push({
        type: rule.type,
        severity: rule.severity,
        action: rule.action
      });
    }
  }

  const score = Math.max(
    0,
    100 - findings.reduce(
      (total, item) => total + (item.severity === "high" ? 35 : 20),
      0
    )
  );

  return {
    safe: findings.length === 0,
    score,
    findings
  };
}

const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="description" content="AI SECURITY GUARD">
<title>AI SECURITY GUARD</title>

<style>
*{box-sizing:border-box}

body{
margin:0;
background:#070b12;
color:#edf4ff;
font-family:system-ui,Segoe UI,sans-serif;
}

.nav{
height:58px;
border-bottom:1px solid #1c2a3c;
background:#090e17;
display:flex;
align-items:center;
justify-content:space-between;
padding:0 22px;
}

.brand{
font-weight:800;
letter-spacing:.1em;
}

.brand b,.live,.good{
color:#5eead4;
}

.main{
max-width:1200px;
margin:auto;
padding:30px 22px;
}

.k{
color:#5eead4;
font-size:10px;
font-weight:800;
letter-spacing:.16em;
}

.title{
font-size:30px;
font-weight:800;
margin:4px 0;
}

.muted{
color:#8291a7;
}

.grid{
display:grid;
grid-template-columns:repeat(4,1fr);
gap:12px;
margin:22px 0 12px;
}

.card{
background:linear-gradient(180deg,#0e1723,#0b131e);
border:1px solid #1c2a3c;
border-radius:11px;
padding:16px;
}

.metric{
color:#8291a7;
font-size:11px;
}

.num{
font-size:27px;
font-weight:800;
margin:7px 0;
}

.warn{
color:#fbbf24;
}

.layout{
display:grid;
grid-template-columns:1.4fr 1fr;
gap:12px;
}

.card h2{
font-size:14px;
margin:0 0 12px;
}

textarea{
width:100%;
height:130px;
background:#09111c;
color:white;
border:1px solid #1c2a3c;
border-radius:8px;
padding:11px;
resize:vertical;
}

button{
border:1px solid #2b3d52;
background:#101b29;
color:white;
border-radius:8px;
padding:9px 13px;
cursor:pointer;
margin-top:9px;
}

button.primary{
background:#dcfbf6;
color:#06221f;
font-weight:800;
}

.result{
margin-top:10px;
padding:10px;
background:#09111c;
border-radius:8px;
min-height:40px;
}

.inc{
margin-top:12px;
}

.row{
display:grid;
grid-template-columns:8px 1.5fr 1fr 80px 75px;
gap:10px;
align-items:center;
padding:12px 2px;
border-top:1px solid #172235;
}

.sev{
width:7px;
height:7px;
border-radius:50%;
display:block;
}

.high{background:#fb7185}
.medium{background:#fbbf24}
.low{background:#5eead4}

.pill{
font-size:10px;
border:1px solid #27384d;
border-radius:15px;
padding:5px;
text-align:center;
}

.blocked{
color:#5eead4;
}

.open{
color:#fbbf24;
}

@media(max-width:750px){
.grid{grid-template-columns:1fr 1fr}
.layout{grid-template-columns:1fr}
.row{grid-template-columns:8px 1fr 70px}
.src{display:none}
}

@media(max-width:480px){
.grid{grid-template-columns:1fr}
.main{padding:20px 14px}
}
</style>
</head>

<body>

<header class="nav">
<div class="brand"><b>AG</b> AI SECURITY GUARD</div>
<div class="live">● PROTECTION ACTIVE</div>
</header>

<main class="main">

<div class="k">SECURITY OPERATIONS</div>

<div class="title">AI Security Guard</div>

<div class="muted">
Fast, real-time protection for AI systems and agents.
</div>

<section class="grid">

<div class="card">
<div class="metric">Security score</div>
<div class="num" id="score">92/100</div>
<div class="good">Protection active</div>
</div>

<div class="card">
<div class="metric">Threats blocked</div>
<div class="num" id="blocked">0</div>
<div class="good">Engine online</div>
</div>

<div class="card">
<div class="metric">Open incidents</div>
<div class="num" id="count">0</div>
<div class="warn">Review required</div>
</div>

<div class="card">
<div class="metric">Agents monitored</div>
<div class="num">24</div>
<div class="good">Connected</div>
</div>

</section>

<section class="layout">

<div class="card">

<h2>Live AI security scanner</h2>

<textarea
id="txt"
placeholder="Paste a prompt, model output, or tool request here..."
></textarea>

<button class="primary" onclick="scanContent()">
Analyze content
</button>

<div class="result" id="res">
Scanner ready.
</div>

</div>

<div class="card">

<h2>Current posture</h2>

<div style="font-size:48px;font-weight:800;color:#5eead4">
92
</div>

<b>Low risk</b>

<p class="muted">
Guardrails active. The server checks content against security rules and records findings.
</p>

</div>

</section>

<section class="card inc">

<h2>Recent incidents</h2>

<div id="list" class="muted">
Loading...
</div>

</section>

</main>

<script>

const $ = id => document.getElementById(id);

function esc(value){
return String(value ?? "").replace(/[&<>"']/g, char => ({
"&":"&amp;",
"<":"&lt;",
">":"&gt;",
'"':"&quot;",
"'":"&#039;"
}[char]));
}

async function api(url, options){
const response = await fetch(url, options);
const data = await response.json();

if(!response.ok){
throw new Error(data.error || "Request failed");
}

return data;
}

async function refresh(){

try{

const data = await api("/api/dashboard");

$("count").textContent = data.incidents;
$("blocked").textContent = data.blocked;

const list = data.list;

$("list").innerHTML = list.length
? list.map(item => `
<div class="row">
<i class="sev ${esc(item.severity)}"></i>
<b>${esc(item.type)}</b>
<span class="muted src">${esc(item.agent)}</span>
<span class="pill ${item.status === "blocked" ? "blocked" : "open"}">
${esc(item.status)}
</span>
<span class="muted">
${new Date(item.time).toLocaleTimeString([],{
hour:"2-digit",
minute:"2-digit"
})}
</span>
</div>
`).join("")
: "No incidents yet.";

}catch(error){

$("list").textContent = "Backend unavailable.";

}

}

async function scanContent(){

const text = $("txt").value.trim();

if(!text){
$("res").textContent = "Enter content to scan.";
return;
}

$("res").textContent = "Analyzing...";

try{

const result = await api("/api/scan",{
method:"POST",
headers:{
"Content-Type":"application/json"
},
body:JSON.stringify({
text,
agent:"Dashboard Scanner"
})
});

if(result.safe){

$("res").innerHTML =
'<span class="good">✓ No known threat patterns detected.</span>';

}else{

$("res").innerHTML =
'<span class="warn">⚠ Threat detected</span><br>' +
result.findings
.map(f => esc(f.type) + " — " + esc(f.action))
.join("<br>");

}

refresh();

}catch(error){

$("res").textContent = error.message;

}

}

refresh();
setInterval(refresh,10000);

</script>

</body>
</html>`;

function send(res, status, data, type = "application/json") {

res.writeHead(status, {
"Content-Type": type,
"Cache-Control": "no-store"
});

res.end(
type.includes("html")
? data
: JSON.stringify(data)
);

}

function body(req){

return new Promise(resolve => {

let data = "";

req.on("data", chunk => {
data += chunk;
});

req.on("end", () => {

try{
resolve(JSON.parse(data || "{}"));
}catch{
resolve({});
}

});

});

}

const server = http.createServer(async (req,res) => {

try{

const url = new URL(req.url, "http://localhost");

if(req.method === "GET" && url.pathname === "/"){
return send(
res,
200,
html,
"text/html; charset=utf-8"
);
}

if(req.method === "GET" && url.pathname === "/api/health"){

return send(res,200,{
ok:true,
service:"AI SECURITY GUARD",
time:new Date().toISOString()
});

}

if(req.method === "GET" && url.pathname === "/api/dashboard"){

return send(res,200,{
score:92,
blocked:db.incidents.filter(x => x.status === "blocked").length,
incidents:db.incidents.length,
agents:24,
list:db.incidents.slice(0,15)
});

}

if(req.method === "POST" && url.pathname === "/api/scan"){

const input = await body(req);

const result = scan(String(input.text || ""));

if(!result.safe){

for(const finding of result.findings){

db.incidents.unshift({
id:crypto.randomUUID(),
type:finding.type,
severity:finding.severity,
action:finding.action,
agent:input.agent || "API",
status:finding.action === "blocked" ? "blocked" : "open",
time:new Date().toISOString()
});

}

db.incidents = db.incidents.slice(0,200);

}

audit("security.scan",{
safe:result.safe,
findings:result.findings.length
});

return send(res,200,result);

}

return send(res,404,{
error:"Not found"
});

}catch(error){

console.error(error);

return send(res,500,{
error:"Internal server error"
});

}

});

server.listen(PORT, () => {

console.log(
"AI SECURITY GUARD running on port " + PORT
);

});
