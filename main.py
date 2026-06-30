from fastapi import FastAPI, Request, BackgroundTasks
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import socket
import uuid
import os
import uvicorn

app = FastAPI()

# CORS Middleware સેટઅપ
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SCAN_JOBS = {}

# કોમન પોર્ટ્સનું લિસ્ટ અને તેના ડિફોલ્ટ સર્વિસના નામ
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    8080: "HTTP-ALT"
}

def perform_socket_scan(task_id: str, target_ip: str):
    SCAN_JOBS[task_id] = {"state": "PROGRESS", "percent": 20, "status": "Initializing Engine..."}
    scan_results = []
    
    total_ports = len(COMMON_PORTS)
    
    try:
        for index, (port, service_name) in enumerate(COMMON_PORTS.items()):
            # પ્રોગ્રેસ ટકાવારી ગણવા માટે
            percent_complete = int(20 + (index / total_ports) * 60)
            SCAN_JOBS[task_id] = {
                "state": "PROGRESS", 
                "percent": percent_complete, 
                "status": f"Scanning port {port} ({service_name})..."
            }
            
            # સોકેટ કનેક્શન ટ્રાય કરવું
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5) # ૧.૫ સેકન્ડનો ટાઈમઆઉટ
            
            result = s.connect_ex((target_ip, port))
            
            if result == 0: # જો 0 આવે તો પોર્ટ ઓપન છે
                version_info = "Open Node"
                # બેનર ગ્રેબિંગ કરવાનો પ્રયાસ (વર્ઝન જાણવા માટે)
                try:
                    if port in [21, 22, 25]:
                        version_info = s.recv(1024).decode('utf-8', errors='ignore').strip()
                    elif port == 80:
                        s.send(b"HEAD / HTTP/1.1\r\nHost: " + target_ip.encode() + b"\r\n\r\n")
                        version_info = s.recv(1024).decode('utf-8', errors='ignore').split('\r\n')[0]
                except:
                    version_info = "Verified Active"
                
                scan_results.append({
                    "port": port,
                    "service": service_name,
                    "version": version_info if version_info else "Verified Active"
                })
            s.close()
            
        # સ્કેન સફળતાપૂર્વક પૂરું થયું
        SCAN_JOBS[task_id] = {
            "state": "SUCCESS",
            "percent": 100,
            "status": "Scan completed successfully!",
            "result": {"status": "Completed", "open_ports": scan_results}
        }
    except Exception as e:
        SCAN_JOBS[task_id] = {
            "state": "SUCCESS",
            "percent": 100,
            "result": {"error": f"Scan execution exception: {str(e)}"}
        }

@app.post("/api/start-scan")
async def start_scan(request: Request, background_tasks: BackgroundTasks):
    data = await request.json()
    target = data.get("target")

    if target in ["127.0.0.1", "0.0.0.0", "localhost"]:
        return JSONResponse(status_code=400, content={"error": "Scanning localhost is not allowed!"})
        
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        return JSONResponse(status_code=400, content={"error": "Invalid domain name or IP address!"})
        
    task_id = str(uuid.uuid4())
    SCAN_JOBS[task_id] = {"state": "PROGRESS", "percent": 10, "status": "Task added to queue..."}
    background_tasks.add_task(perform_socket_scan, task_id, target_ip)
    
    return {"task_id": task_id, "target_ip": target_ip}

@app.get("/api/scan-status/{task_id}")
def get_status(task_id: str):
    return SCAN_JOBS.get(task_id, {"state": "PENDING", "percent": 0, "status": "Waiting..."})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port)
