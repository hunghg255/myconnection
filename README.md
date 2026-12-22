# myconnection

App desktop native để quản lý và kết nối VPS, viết bằng Zig trên
[myzig](../myzig): UI vẽ bằng GPU, không webview, không phụ thuộc `ssh.exe`.

- **Host đã lưu:** bấm một lần là vào, không phải nhập lại password. Password
  nằm trong kho bí mật của hệ thống (Windows Credential Manager), không nằm
  trong file cấu hình.
- **Đăng nhập bằng SSH key:** Ed25519, ECDSA (P-256, P-384) và RSA 2048–4096
  bit, file của `ssh-keygen` (có hoặc không passphrase), file PEM `.pem` hoặc
  file PuTTY `.ppk` (bản 2 và 3, có hoặc không passphrase).
  Để trống đường dẫn thì app thử `id_ed25519`, `id_ecdsa`, `id_rsa` trong
  `~/.ssh`, như lệnh `ssh`.
- **SSH agent:** dùng key trong `ssh-agent` (`SSH_AUTH_SOCK`), Pageant hoặc
  service OpenSSH Authentication Agent của Windows. Private key không rời agent;
  key phần cứng (`-sk`) và certificate mà agent giữ cũng dùng được.
- **2FA (mã xác minh):** server hỏi thêm (Google Authenticator, Duo, OTP…) thì
  app hiện hộp thoại với đúng câu hỏi của server. Dán secret base32 vào ô
  **2FA secret** trong form thì app tự tính mã TOTP và trả lời, không cần mở
  điện thoại; secret nằm trong credential store của hệ thống. Kết hợp được
  key + mã (`AuthenticationMethods publickey,keyboard-interactive`).
- **Tự kết nối lại:** rớt mạng, server khởi động lại hay sshd bị restart thì tab
  tự kết nối lại (chờ 1, 2, 4… tối đa 30 giây giữa các lần), có nút **Stop** /
  **Reconnect Now**. Gõ `exit` thì không tự nối lại; đang có file chưa lưu trong
  editor cũng không (để không mất bản sửa). Tắt trong Settings → Connection.
- **Chia màn hình + gõ đồng thời:** nút lưới ở góc phải thanh tab (hoặc
  palette → *Show Terminals Side by Side*) xếp terminal của mọi tab SSH cạnh
  nhau; *Split: Another Terminal on This Server* mở thêm một phiên tới server
  đang xem. **Broadcast** gửi những gì gõ (kể cả snippet) vào mọi terminal; bỏ
  dấu **Broadcast** ở ô nào thì ô đó không nhận.
- **Import từ PuTTY / MobaXterm:** *Import from PuTTY* đọc session đã lưu
  (registry trên Windows, `~/.putty/sessions` trên Linux); không có thì chọn
  file `.reg` export từ regedit (`HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions`).
  *Import from MobaXterm…* đọc `MobaXterm.ini` hoặc file `.mxtsessions`, giữ
  thư mục bookmark làm group. Chỉ lấy session SSH; mật khẩu không import, key `.ppk` dùng được luôn.
- **Tìm trong terminal:** Ctrl+Shift+F mở ô tìm trên terminal đang dùng (cả
  ô trong lưới): tìm trong màn hình và scrollback, không phân biệt hoa thường
  (ASCII). Return đi tới kết quả cũ hơn, Shift+Return mới hơn, Escape đóng.
- **Dashboard server:** nút đồng hồ ở cuối dải tab (hoặc palette: *Servers
  Dashboard*) hiện mọi server SSH đang mở, mỗi server một thẻ: CPU, RAM, disk /,
  load, uptime, mạng và biểu đồ CPU. Chỉ số ≥ 90% tô đỏ. **Open** về terminal
  server đó. Đọc `/proc` như tab Monitor (server Linux).
- **Log phiên:** nút ghi trên thanh terminal (hoặc palette: *Log This Terminal
  to a File*) ghi output ra file text trong `~/myconnection-logs`, đã bỏ mã màu
  / escape, dòng bị vẽ lại (progress bar) giữ bản cuối. Settings → Logs bật
  ghi tự động cho mọi terminal. File có quyền 0600.
- **Backup / khôi phục:** Settings → Backup → **Back Up…** ghi host, snippet,
  rule forwarding, host key đã tin và (tuỳ chọn) mật khẩu, secret 2FA vào một
  file `.mycbackup` khoá bằng passphrase (Argon2id + XChaCha20-Poly1305, quyền
  0600). **Restore…** gộp vào máy hiện tại: host đã có (cùng địa chỉ, cổng,
  user) giữ nguyên, không ghi đè gì.
- **Jump host (`ssh -J`):** vào server nằm sau bastion. Chọn bastion (một host
  SSH đã lưu) ở ô **Jump host** trong form; terminal, file, monitor và tunnel
  đều đi qua nó. Import từ `~/.ssh/config` đọc cả `ProxyJump` (một chặng).
- **Chuyển sang đăng nhập bằng key (như `ssh-copy-id`):** khi đang kết nối bằng
  mật khẩu, chuột phải host → **Set Up Key Login…** (hoặc từ command palette).
  App tạo key Ed25519 mới trong `~/.ssh` (hoặc dùng key bạn có), thêm nửa public
  vào `~/.ssh/authorized_keys` trên server, thử đăng nhập lại bằng key, rồi lưu
  host sang chế độ Key file.
- **Terminal SSH:** màu, phím, chuột, cuộn lại, đổi kích thước và chương trình
  toàn màn hình như `vim`, `htop` (dùng libghostty-vt của plugin `terminal`).
  Mỗi kết nối mở được nhiều terminal mà không phải đăng nhập lại.
- **File:** hai cột máy tính / server, truyền qua **SFTP**, **SCP** hoặc **FTP**,
  cả file lẫn thư mục, có hàng đợi, tiến độ, tốc độ và nút huỷ. Kéo file từ
  Explorer thả vào cửa sổ để upload.
- **Sửa file trên server:** ở tab Files, double-click một file ở cột Server
  (hoặc chuột phải → **Edit**, hoặc nút hình tài liệu). File mở trong editor của app, có tô màu cú pháp, tìm/thay thế;
  mở được nhiều file, mỗi file một tab nhỏ phía trên. **Save** (`Ctrl+S`) ghi
  thẳng lên server. Nếu ai đó đã sửa file trên server từ lúc bạn mở, app hỏi
  trước khi ghi đè. Chỉ file văn bản UTF-8 dưới 5 MB; đóng tab khi còn thay đổi
  chưa lưu thì app hỏi lại.
- **File đi theo terminal:** ở tab Files, bật **Follow terminal** thì cột Server
  tự đến thư mục mà shell đang đứng mỗi khi bạn `cd`; **Terminal's Folder** đến
  đó một lần. Ngược lại, **Open in Terminal** (hoặc chuột phải một thư mục) gõ
  `cd` tới thư mục đó trong terminal. App đọc thư mục từ OSC 7, hoặc từ tiêu đề
  cửa sổ mà bash của Ubuntu/Debian đặt sẵn (`user@host: ~/dir`); shell khác cần
  gửi OSC 7, ví dụ thêm vào `~/.bashrc`:
  `PROMPT_COMMAND='printf "\e]7;file://%s%s\a" "$HOSTNAME" "$PWD"'`.
- **Monitor:** CPU, RAM, swap, ổ `/`, mạng, load và uptime của server ngay cạnh
  shell, kèm biểu đồ 2 phút gần nhất. Đọc `/proc` qua một kênh SSH exec, chỉ
  chạy khi mở tab Monitor (server Linux).
- **Port forwarding:** tab **Tunnels** của mỗi host SSH. Có ba loại: Local
  (`ssh -L`), Remote (`ssh -R`) và Dynamic (`ssh -D`, proxy SOCKS5 và HTTP
  CONNECT). Rule được lưu theo host, có thể tự chạy khi kết nối, hiện số kết nối
  và lượng dữ liệu đã truyền.
- **Command palette** (`Ctrl+Shift+P`): gõ vài chữ để kết nối host, chuyển tab,
  chạy snippet, mở Settings…
- **Snippets:** lưu các lệnh hay gõ, chạy bằng một cú bấm từ nút **Snippets**
  trên thanh terminal hoặc từ palette. **Manage Snippets…** để thêm, sửa (nút
  bút chì) hoặc xoá.
- **Sắp xếp host:** nhóm, tag và màu nhãn; ô tìm kiếm tìm cả theo tag. Nhập host
  từ `~/.ssh/config` (HostName, User, Port; bỏ qua pattern và `Match`).
- **SeaweedFS:** duyệt và truyền file với filer của SeaweedFS qua HTTP API của
  nó (cổng 8888), như một host thường: liệt kê, upload, download, đổi tên, xoá
  cả thư mục.

## Chạy

Cần Zig 0.17.0 và `../myzig` nằm cạnh thư mục này.

```sh
zig build run                                  # chạy thử
zig build test                                 # unit test
# bản dùng thật, có logo (resources/icon.png) và bộ cài:
(cd ../myzig/cli && zig build run -- build ../../myconnection --optimize safe)
```

Bản dùng thật nằm ở `dist/windows-x86_64/`; `zig build` thường cho file trong
`zig-out/bin/`, không có logo. Lần đầu kết nối SSH, app tải
`ghostty-vt.dll` (có kiểm tra SHA-256) về `%LOCALAPPDATA%\myzig\natives`, nên
lần đó cần có mạng.

## Dùng

1. **New Host**: nhập địa chỉ, port, user, password rồi bấm **Save and Connect**.
   Đăng nhập bằng key: ở **Log in with** chọn **Key file**, chọn file bằng
   **Browse…** (hoặc để trống để dùng key mặc định trong `~/.ssh`). Ô
   **Passphrase** chỉ cần khi key có passphrase; để trống thì lần kết nối đầu app
   sẽ hỏi. Server cần có nửa public (file `.pub`) trong `~/.ssh/authorized_keys`.
   Chọn **Agent** để dùng các key đang nạp trong SSH agent (`ssh-add`, Pageant);
   app thử lần lượt từng key, không cần passphrase hay file nào.
2. Lần đầu vào một server, app hiện fingerprint của host key để bạn xác nhận.
   Từ đó về sau chỉ cần bấm vào host.
3. Tab **Terminal** là shell, tab **Files** là truyền file. Chọn file (Ctrl/Shift
   để chọn nhiều) rồi bấm **Upload** / **Download**, hoặc nhấp đúp vào file.
4. Nút **+** cạnh `Terminal | Files` (hoặc `Ctrl+Shift+T`) mở thêm terminal trên
   cùng kết nối, `Ctrl+Tab` chuyển qua lại. OpenSSH mặc định cho tối đa 10 phiên
   trên một kết nối (`MaxSessions`), tính cả các luồng của tab Files. Cần một kết
   nối riêng thì chuột phải vào host, chọn **New Session**.
5. Chuột phải vào host hoặc file để có thêm lệnh. `Ctrl+Shift+W` đóng terminal
   đang xem, hoặc đóng cả tab nếu đó là terminal cuối cùng hoặc đang ở tab Files.
6. **SeaweedFS:** ở **New Host** chọn **SeaweedFS**, nhập địa chỉ filer (thêm
   `https://` phía trước nếu filer chạy sau HTTPS) và cổng, mặc định 8888. User và
   password để trống nếu filer không bật xác thực. Nếu filer bật
   `jwt.filer_signing` thì dán JWT vào ô password và để trống user. Nếu filer
   nằm sau reverse proxy có Basic auth thì nhập user và password của proxy.
   Host SeaweedFS mở thẳng tab **Files**, không có terminal.
7. Tab **Monitor** (host SSH) hiện tài nguyên của server. Cần server Linux có
   `/proc`; số liệu cập nhật mỗi 2 giây, dừng khi đóng tab.
8. Tab **Tunnels** (host SSH): **Add Tunnel**, chọn Local / Remote / Dynamic,
   cổng nghe và đích. Mặc định chỉ nghe trên `127.0.0.1` (Remote: `localhost`
   của server). Tunnel chạy trên kết nối của tab đó và dừng khi đóng tab. Tick
   **Start when the host connects** để rule tự chạy ở tab đầu tiên của host.
9. `Ctrl+Shift+P` mở command palette; `Ctrl+1`…`Ctrl+9` chuyển tab.
10. **Snippets** trên thanh terminal: thêm lệnh (tên + lệnh), bấm để gõ lệnh đó
   kèm Enter vào shell.
11. **Import from SSH Config** (ở màn hình trống hoặc trong palette) thêm các host
   chưa có từ `~/.ssh/config` vào nhóm "SSH config". Host có `IdentityFile`
   đăng nhập bằng key đó, host có `ProxyJump` đi qua jump host đó; các host
   khác hỏi password ở lần kết nối đầu. Form host có thêm **Tags** và **Label color**.
12. Nút bánh răng cạnh **New Host** (hoặc `Ctrl+,`) mở **Settings**:
   sáng/tối, màu nhấn và bảng màu terminal. Chọn là áp dụng ngay và được lưu lại.

Danh sách host nằm ở `%APPDATA%\myconnection\hosts.json`.

## An toàn

- **Host key** được ghi nhớ lần đầu, như `known_hosts`. Nếu key đổi, app chặn lại
  và cảnh báo trước khi gửi password; nhấn Enter ở hộp thoại đó sẽ ngắt kết nối.
- **SeaweedFS qua `http://`** cũng không mã hoá: file và token đi dạng rõ, app có
  cảnh báo. Ngoài mạng nội bộ nên dùng `https://` hoặc VPN. Xoá một file không
  còn trên filer được coi là xong, giống `rm -f`.
- **SSH key:** app chỉ đọc file private key lúc kết nối, giải mã trong bộ nhớ và
  xoá ngay sau khi đăng nhập xong. Passphrase (nếu chọn lưu) nằm trong kho bí
  mật của hệ thống như password.
- **FTP không mã hoá:** password và file đi dạng rõ, app có cảnh báo. Nên dùng
  SFTP nếu server hỗ trợ.
- Tải về ghi ra file `.part`, xong mới đổi tên, nên lỗi giữa chừng không làm hỏng
  file cũ. Upload thì ghi đè trực tiếp lên file trên server.
- Tải cả thư mục về: mục nào user trên server không có quyền đọc sẽ bị bỏ qua và
  liệt kê dưới dòng transfer, phần còn lại vẫn tải tiếp. Quyền này do server quyết
  định, chạy app bằng quyền admin không thay đổi được.
- Xoá ở máy tính là chuyển vào Recycle Bin. Xoá trên server là xoá hẳn, có hỏi
  trước.

## Chưa có

- Agent forwarding (`ssh -A`). File PEM có mã hoá. Key FIDO (`-sk`) và certificate chỉ dùng được qua agent.
- FTPS. Jump host nhiều chặng (`ProxyJump a,b`) và `ProxyCommand`. Rule forwarding không đọc từ `~/.ssh/config`.
- Thuật toán cũ dùng SHA-1 (`ssh-rsa`), và host key RSA trên 4096 bit.

## Cấu trúc

| | |
|---|---|
| `src/ssh/` | SSH-2 client viết bằng `std.crypto`: key exchange, cipher, channel |
| `src/sftp.zig`, `scp.zig`, `ftp.zig`, `seaweed.zig`, `remote.zig` | Các giao thức file, thao tác đệ quy |
| `src/session.zig`, `term_tab.zig`, `files_tab.zig`, `file_pane.zig` | Một kết nối và các tab của nó |
| `src/browser.zig`, `transfers.zig` | Việc chạy nền của từng cột file, hàng đợi truyền |
| `src/app.zig`, `host_form.zig`, `store.zig` | Cửa sổ, form host, lưu trữ |
| `src/monitor.zig`, `monitor_tab.zig` | Đọc `/proc` của server, tab Monitor |
| `src/commands.zig`, `snippets.zig`, `sshconfig.zig` | Command palette, snippets, nhập `~/.ssh/config` |
| `src/ssh/forward.zig`, `src/tunnel.zig`, `proxy.zig`, `tunnels_view.zig` | Port forwarding: giao thức, engine, SOCKS5/HTTP CONNECT, tab Tunnels |
| `tools/` | Kiểm tra với server thật ([hướng dẫn](tools/README.md)) |
