# Web ký & cài IPA trực tiếp trên iPhone (tự host trên Windows)

Chọn chứng chỉ → ký lại IPA → bấm **Cài đặt** trên iPhone (Safari) là cài xong, không cần máy tính ở phía iPhone trong lúc cài.

Chạy trên máy của bạn (Windows 10, Python 3.15, Node không cần). Bộ ký là
[zsign](https://github.com/zhlynn/zsign) (mã nguồn mở, bản Windows x64, đã kiểm tra SHA-256 khi tải).
Phần còn lại của web chỉ dùng thư viện chuẩn của Python + `cryptography` (đã có sẵn trên máy này).

## 1. Cài đặt

Mở PowerShell trong thư mục `ipa-signer\` rồi chạy:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Script này: cài `cryptography` bằng pip, tải `zsign.exe` vào `tools\zsign\` (đối chiếu SHA-256
`6fb5e12a…bf62bad77f7`, sai là dừng), tạo các thư mục `data\`, `input\`.

> Nếu máy chưa có Python: tải tại https://www.python.org (bản 3.11+), nhớ tick "Add python.exe to PATH".

## 2. Chạy server

```powershell
.\run.bat
```

rồi mở http://127.0.0.1:8787 trên máy tính.

Lần chạy đầu tiên, nếu thư mục `input\` có sẵn file `.ipa` và/hoặc `.zip` chứng chỉ, server tự nhập chúng
vào danh sách (mật khẩu lấy từ `readme.txt` trong zip nếu giải mã được). File gốc trong `input\` không bị xoá/sửa.

Dòng lệnh tuỳ chọn: `python server.py --host 127.0.0.1 --port 8787 --https-cert cert.pem --https-key key.pem`
để server tự phục vụ HTTPS (xem mục 4 cách 2).

## 3. Ký & cài

1. Tab **Ứng dụng** → upload `.ipa`. Web tự đọc tên, icon, Bundle ID, phiên bản, dung lượng, kiến trúc (arm64…).
2. Tab **Chứng chỉ** → thêm `.p12` + `.mobileprovision` + mật khẩu (hoặc upload 1 file `.zip` gồm cả hai + `readme.txt` chứa mật khẩu).
   Web kiểm tra: giải mã .p12 đúng mật khẩu không, cert trong .p12 có khớp cert trong profile không, ngày hết hạn.
3. Mục **Ký ứng dụng** (hiện khi đã có IPA + chứng chỉ) → chọn IPA/chứng chỉ → Bundle ID →
   **Ký IPA**. Xem tiến trình + log trực tiếp. Nếu profile cố định App ID (như profile enterprise dưới đây),
   Bundle ID bị khoá theo đúng App ID đó — đó là quy định của chính profile, không phải lỗi web.
4. Tab **Đã ký & Cài đặt** → **Cài đặt IPA** trên iPhone (xem mục 4), hoặc copy link **Trang cài đặt** gửi sang iPhone.

Lần cài đầu với chứng chỉ enterprise, trên iPhone còn 1 bước của Apple: vào
**Cài đặt → Cài đặt chung → VPN & Quản lý thiết bị → [tên tổ chức] → Tin cậy**, rồi mới mở được app.

## 4. HTTPS (bắt buộc để iPhone cài OTA)

iOS chỉ tải `manifest.plist` qua **HTTPS** bằng chứng chỉ được tin cậy. Làm 1 trong 2 cách:

### Cách 1 (khuyên dùng, miễn phí): Cloudflare Tunnel

Không mở port, không cần domain, được cấp URL `https://…trycloudflare.com` tin cậy:

1. Tải `cloudflared.exe` từ https://github.com/cloudflare/cloudflared/releases (file `cloudflared-windows-amd64.exe`).
2. Chạy server như mục 2, rồi chạy:

   ```powershell
   .\cloudflared.exe tunnel --url http://localhost:8787
   ```

3. Copy URL `https://….trycloudflare.com` → dán vào tab **Cài đặt** trên web → **Lưu**.
4. Giữ cả server và cloudflared chạy trong lúc cài trên iPhone. Tắt là link chết (URL quick-tunnel đổi mỗi lần chạy).

Muốn URL cố định: tạo domain miễn phí (ví dụ duckdns) + Cloudflare Tunnel dạng named tunnel — làm theo
https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/ (ngoài phạm vi tài liệu này).

### Cách 2: tự cấp chứng chỉ cho server

- Dùng chứng chỉ domain thật (Let’s Encrypt…) trỏ về máy này, chạy
  `python server.py --https-cert public.pem --https-key private.key` rồi lưu `https://domain-của-bạn` vào mục Cài đặt. — hoặc —
- Dùng `mkcert` (https://github.com/FiloSottiglia/mkcert): tạo CA local, **cài đặt + tin cậy CA đó trên iPhone**
  (Cài đặt → Cài đặt chung → Giới thiệu → Đặt độ tin cậy chứng chỉ), rồi dùng cert mkcert thổi vào server.
  Cách này chỉ hợp lệ trong LAN nhà bạn.

## 5. Về "DNS chống thu hồi chứng chỉ" — giới hạn thực tế

**DNS không cứu được chứng chỉ đã bị Apple thu hồi.** Giải thích ngắn:

- Khi ký/cài/mở app doanh nghiệp (enterprise), iPhone kiểm tra trạng thái chứng chỉ với hệ thống của Apple
  (OCSP/kiểm tra thu hồi, tính toàn vẹn profile, và đánh giá phía máy chủ Apple). Bị thu hồi ở phía Apple là bị
  thu hồi trên **mọi** máy, bất kể DNS.
- Nhiều dịch vụ "DNS chống revoke" thực chất là chặn một số domain kiểm tra của Apple (thường là domain OCSP).
  Chặn đường kiểm tra *có thể* làm iOS trì hoãn phát hiện thu hồi trong một thời gian ở một số phiên bản iOS,
  nhưng: (a) đó là đánh cược với thời điểm Apple xoá hiệu lực phía server, (b) cách chặn đó làm yếu kiểm tra
  bảo mật của thiết bị chính bạn, (c) Apple thay đổi cơ chế kiểm tra liên tục giữa các bản iOS.
  Dự án này **không** xây dựng cơ chế vượt kiểm tra của Apple, đúng yêu cầu của bạn.
Profile/cert ở đây là profile enterprise (*HandyGW InHouse*, Yonsei Medical Center) có hạn tới **19/01/2027**;
  cert tới 26/02/2027. Enterprise cert bị lạm dụng/thu hồi khá thường xuyên — hãy coi đây là chứng chỉ dùng thử,
  có phương án lâu dài ở mục 6.

## 6. Giới hạn khác & phương án thay thế

- **App bị mã hoá FairPlay (App Store) thì ký lại không được** nếu binary còn mã hoá
  (có `LC_ENCRYPTION_INFO`). IPA ở đây (`VietHoaSP-OnDevice-0.3.10.ipa`, arm64 thin, không mã hoá) ký lại bình thường —
  đã ký thử thành công với chứng chỉ Yonsei.
- **Profile enterprise cố định App ID** `8WS935F83D.com.severance.mobile.yuhsGW` → bản ký ra có Bundle ID đó.
  Cài đè lên bản đang dùng Bundle ID khác sẽ như cài 1 app mới (mất dữ liệu app cũ nếu khác Bundle ID).
- **Chứng chỉ Apple Developer cá nhân/tổ chức** ($99/năm, cần tài khoản trả phí): profile development hết hạn 1 năm,
  cài tối đa theo số thiết bị đã đăng ký; distribution chính thống là App Store/TestFlight (không giới hạn thiết bị, không sợ revoke kiểu enterprise).
  Đó là đường dài hạn nếu bạn dùng thường xuyên. Chứng chỉ enterprise Yonsei chỉ dùng khi bạn thật sự có quyền dùng nó.
- **Server phải online trong lúc iPhone tải app** (manifest + file IPA đều lấy từ máy này qua tunnel).
  Cài xong thì app tự chạy, không cần server nữa (trừ khi bị kiểm tra thu hồi).
- **iOS 27 (bản bạn đang dùng)**: kênh `itms-services://` OTA vẫn là cơ chế chính thức của Apple; nếu một bản iOS
  tương lai siết chặt OTA enterprise thì phương án thay thế là TestFlight/App Store hoặc cài bằng máy tính
  (AltServer/SideStore/ideviceinstaller) — web này vẫn ký ra file `.ipa` chuẩn để dùng các đường đó.

## 7. Bảo mật dữ liệu của bạn

- Mật khẩu `.p12` được mã hoá bằng khoá `data\master.key` (Fernet), không hardcode, không bao giờ trả về trình duyệt.
- File `.p12`/`.mobileprovision` lưu ở `data\certs\<id>\` — thư mục này nằm trong `.gitignore`, không được web phục vụ ra ngoài.
- Server mặc định chỉ nghe `127.0.0.1`. Khi phơi ra internet qua tunnel, **hãy đặt Admin token** ở tab Cài đặt
  (các thao tác upload/ký/xoá sẽ cần token; link cài đặt công khai dùng UUID ngẫu nhiên nên chỉ ai có link mới cài được).
- Chỉ ký bằng chứng chỉ bạn có quyền sử dụng. Không chia sẻ link cài đặt công khai nếu không muốn người khác tải IPA.

## 8. Xử lý lỗi thường gặp

| Triệu chứng | Nguyên nhân hay gặp | Xử lý |
|---|---|---|
| iPhone bấm Cài đặt không hiện gì | Chưa có HTTPS tin cậy, hoặc Base URL sai | Mục 4 + tab Cài đặt phải hiện Base URL `https://…` |
| "Unable to Download App" | Server/tunnel tắt, hoặc manifest trỏ sai host | Bật lại server + cloudflared; kiểm tra Base URL |
| Cài xong mở app báo "Untrusted Enterprise Developer" | Chưa tin cậy cert | VPN & Quản lý thiết bị → Tin cậy (mục 3) |
| Mở app bị đóng ngay / "app no longer available" | Chứng chỉ/profile bị Apple thu hồi hoặc hết hạn | Không có cách khắc phục bằng DNS (mục 5); dùng cert hợp lệ khác |
| Web báo sai mật khẩu .p12 | Mật khẩu trong form ≠ mật khẩu thật | Nhập lại; thử upload dạng ZIP để web đọc readme.txt |
| zsign báo lỗi | Binary mã hoá FairPlay, hoặc thiếu extension/watch không ký được | Xem log trong web; gửi log để sửa |

## 9. Trang test DNS (`dns-test.html`)

- Mở trực tiếp file `dns-test.html` ở thư mục gốc dự án, hoặc qua server tại `/dns-test`.
- Trang đo (không chặn/sửa DNS): IP công khai của mạng hiện tại, đáp án DNS chuẩn của các domain kiểm tra
  chứng chỉ (qua DNS-over-HTTPS của Cloudflare/Google), và việc thiết bị có tới được `ocsp.apple.com` qua
  đúng mạng của nó hay không. Mở trang trên iPhone để đo ngay trên thiết bị đó.
- Trong web ký, mỗi bản đã ký có nút **"Kiểm tra thu hồi"**: server chạy `zsign -C` hỏi thẳng OCSP của Apple
  và hiện kết quả (Valid/Revoked, ngày hết hạn). Đây là cách biết chắc cert còn sống hay đã chết.
- Trang cũng giải thích mô hình "danh sách cert free" của các dịch vụ bên ngoài (cert enterprise bị chia sẻ,
  dịch vụ ký bằng cert của họ, hay cert Apple ID miễn phí 7 ngày) để bạn đánh giá rủi ro — dự án không thu
  thập/chia sẻ cert của bên thứ ba.

## 10. Cấu trúc thư mục

```
ipa-signer\
  server.py            backend (HTTP API, parser IPA/cert, chạy zsign, sinh manifest.plist)
  static\index.html    giao diện tiếng Việt, nền tối, 1 file (HTML+CSS+JS)
  install.ps1          cài đặt 1 lần trên Windows (pip + tải zsign có kiểm SHA-256)
  run.bat              chạy server ở 127.0.0.1:8787
  dns-test.html        trang test DNS/chứng chỉ độc lập (mở trực tiếp hoặc qua /dns-test)
  input\               (tuỳ chọn) thả .ipa/.zip vào đây để lần chạy đầu tự nhập
  tools\zsign\zsign.exe bộ ký mã nguồn mở
  data\                apps / certs / signed / work + config.json + master.key (không chia sẻ)
```
