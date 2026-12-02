




Q1: Mật khẩu tài khoản Windows của Natsume

Liệt kê registry hive trong RAM:

```vol -f memdump.raw windows.registry.hivelist```
Kết quả có đủ các hive cần thiết:

0xae0f5e289000  \REGISTRY\MACHINE\SYSTEM
0xae0f61945000  \SystemRoot\System32\Config\SECURITY
0xae0f61ad8000  \SystemRoot\System32\Config\SAM
0xae0f62480000  \??\C:\Users\natsume\ntuser.dat

Có SYSTEM (chứa boot key) và SAM (chứa hash) nên có thể dump NT hash trực tiếp từ RAM.

Lưu ý: bản Volatility 3 này không có plugin windows.hashdump (đã bị loại khỏi core).

Dump hive từ RAM:

vol -f memdump.raw windows.registry.hivelist --dump

→ ra các file registry.SYSTEM.<offset>.hive, registry.SAM.<offset>.hive, registry.SECURITY.<offset>.hive.
Lấy hash/secrets bằng pypykatz (impacket secretsdump.py bị lỗi đọc SAM hive tái dựng từ RAM — read length must be non-negative or -1, nên dùng parser riêng của pypykatz thay thế):

pypykatz registry SYSTEM --sam SAM --security SECURITY

<img width="1389" height="607" alt="image" src="https://github.com/user-attachments/assets/934521f9-442f-4f19-b78c-1061945babe1" />

Dùng ```https://crackstation.net/``` để crack hash tìm password

<img width="1532" height="611" alt="image" src="https://github.com/user-attachments/assets/521235ef-469a-472c-8c11-72bf18489d1b" />

Q2: Tên file thực thi độc hại trên máy Natsume

Mình sử dụng plugin pslist để lọc ra các tiến trình:

<img width="1197" height="725" alt="image" src="https://github.com/user-attachments/assets/158ff2ba-c5b2-46e0-9a9e-53cea082105e" />


Nhìn qua pslist thì hầu hết là process hệ thống chuẩn (svchost, services, lsass, explorer...)

Mình sẽ sử dụng plugins ShimCache vì nó ghi lại đường dẫn đầy đủ + thời gian sửa đổi của hầu như mọi file thực thi từng chạy (hoặc thậm chí chỉ được liệt kê) trên máy Windows, kể cả khi process đã kết thúc từ lâu. Đây là nguồn artifact kinh điển trong DFIR để tìm malware đã chạy xong

<img width="1407" height="492" alt="image" src="https://github.com/user-attachments/assets/7785a671-5063-4948-b2a6-36bd11114159" />

```vol -f memdump.raw windows.shimcachemem.ShimcacheMem```
Q2 answer: ModCollabTool.exe






