## Hướng dẫn sử dụng (Usage)

### Bước 1: Khởi động Ollama Server (QUAN TRỌNG)
Trước khi chạy tool, bạn **BẮT BUỘC** phải bật Ollama Server để code có thể kết nối với AI.

Mở một cửa sổ Terminal riêng và chạy:
```bash
ollama serve
```
> **Lưu ý:** Giữ cửa sổ này mở trong suốt quá trình chạy tool. Nếu tắt đi, tool sẽ báo lỗi kết nối.

### Bước 2: Chạy Vulseye
Mở một cửa sổ Terminal khác tại thư mục dự án và chạy lệnh:

```bash
python main.py <đường_dẫn_file_contract.sol>
```

**Ví dụ:**
```bash
python main.py contracts/BadVault.sol
```
