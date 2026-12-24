"""Fake Oxidized, LibreNMS and Docker API servers for test_github.py."""
import json, os, socketserver, threading, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
NEXT=[]
class Ox(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        if self.path=="/nodes.json":
            body=json.dumps([{"name":"10.20.0.1","full_name":"default/10.20.0.1","ip":"10.20.0.1","group":"default","model":"RouterOS","last":{"status":"success","end":"2026-12-23 10:00:00 UTC","time":2.3}},
                             {"name":"10.255.0.2","full_name":"10.255.0.2","ip":"10.255.0.2","group":None,"model":"RouterOS","last":{"status":"no_connection","end":"2026-12-23 10:01:00 UTC","time":0.24}}])
        elif self.path.startswith("/node/next/") or self.path=="/reload":
            NEXT.append(self.path); body='"ok"'
        elif self.path=="/_next": body=json.dumps(NEXT)
        elif self.path.startswith("/nodes?"):
            b=("<html>nodes host="+self.headers.get("Host","")+" cookie="+self.headers.get("Cookie","")+"</html>").encode()
            self.send_response(200); self.send_header("Content-Type","text/html"); self.send_header("Set-Cookie","rack=1"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b); return
        elif self.path=="/go":
            self.send_response(302); self.send_header("Location","http://"+self.headers.get("Host","")+"/nodes?x=1"); self.send_header("Content-Length","0"); self.end_headers(); return
        else: self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(body.encode())
class Lnms(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        if self.headers.get("X-Auth-Token")!="lnmstok": self.send_response(401); self.end_headers(); return
        p=self.path
        if p=="/api/v0/oxidized": body=[{"hostname":"10.20.0.1","os":"RouterOS","ip":"10.20.0.1","group":"default"},{"hostname":"10.255.0.2","os":"RouterOS","ip":"10.255.0.2"},{"hostname":"10.206.15.42","os":"Airfiber","ip":"10.206.15.42"},{"hostname":"10.30.0.5","os":"RouterOS","ip":"10.30.0.5"}]
        elif p=="/api/v0/devices": body={"devices":[{"device_id":1,"hostname":"10.20.0.1","sysName":"Aspen","hardware":"RB5009"},{"device_id":2,"hostname":"10.255.0.2","sysName":"Midhill-core","hardware":"CCR2116"},{"device_id":3,"hostname":"10.206.15.42","sysName":"af-1","hardware":"AF5XHD"},{"device_id":4,"hostname":"10.30.0.5","sysName":"Midhill-sw","hardware":"CRS317-1G-16S+"}]}
        elif p=="/api/v0/devicegroups": body={"groups":[{"name":"Network Devices"},{"name":"Towers"}]}
        elif p.startswith("/api/v0/devicegroups/Network"): body={"devices":[{"device_id":1},{"device_id":2},{"device_id":4}]}
        else: self.send_response(404); self.end_headers(); return
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(body).encode())
class Dock(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def address_string(self): return "unix"
    def do_GET(self):
        if self.path.startswith("/containers/oxidized/json"):
            b=json.dumps({"State":{"Status":"running","StartedAt":"2026-12-23T09:00:00.1Z"},"Config":{"Image":"oxidized/oxidized:latest"},"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}}}).encode()
        elif "/logs" in self.path:
            def fr(s,t): d=t.encode(); return bytes([s,0,0,0])+len(d).to_bytes(4,"big")+d
            b=fr(1,"I, [2026] INFO -- : Configuration updated\n")+fr(2,"W, [2026] WARN -- : 10.255.0.2 status no_connection\n")
        else: self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        open(os.environ["S"]+"/restarted","a").write(self.path+"\n"); self.send_response(204); self.end_headers()
class US(socketserver.ThreadingMixIn, socketserver.UnixStreamServer): pass


def start(S):
    """Start fake Oxidized, LibreNMS and Docker (unix socket at S/docker.sock) in this process.
    Returns (oxidized_url, librenms_url, docker_sock)."""
    sock = S + "/docker.sock"
    if os.path.exists(sock): os.remove(sock)
    ox, ln = HTTPServer(("127.0.0.1", 0), Ox), HTTPServer(("127.0.0.1", 0), Lnms)
    for srv in (ox, ln, US(sock, Dock)):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{ox.server_address[1]}", f"http://127.0.0.1:{ln.server_address[1]}", sock
