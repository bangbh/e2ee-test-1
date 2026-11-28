# SafeMeet ARM64 Benchmark — Android app (source + build workflow)

## Trạng thái kiểm chứng

- Mã nguồn gốc đã được kiểm SHA-256 và **áp đúng ba bản vá v15/v16**.
- App Android dùng **Rust JNI, chạy các thao tác thật của thư viện SafeMeet**. Không sử dụng JS giả lập, Python mô phỏng, hay số liệu bịa.
- Gói này **chưa có file APK biên dịch sẵn**: môi trường tạo gói không có Rust/Cargo, Android SDK/NDK/Gradle và không có mạng truy cập toolchain. Mã JNI/Java **chưa thể compile/test trên Android** trong môi trường đó.
- Để tạo APK, chạy GitHub Actions hoặc build trên máy có Android SDK/NDK theo bên dưới. Nếu lỗi compile, cần sửa trên log thực; đừng báo là đã đo thành công khi chưa chạy.

## Cách đơn giản nhất: build APK bằng GitHub Actions (không cần Termux trên điện thoại)

1. Tạo repository **PRIVATE** mới trên GitHub (vì toàn bộ source SafeMeet được tải lên).
2. Trên Mac, giải nén gói này. Upload toàn bộ các file/thư mục, **kể cả `.github/workflows/build-android-apk.yml`**, vào repository mới, trong nhánh `main`. GitHub web UI không tiện khi upload nhiều file: cách dễ hơn là dùng GitHub Desktop để commit/push toàn bộ folder.
3. GitHub > **Actions** > **Build SafeMeet Android ARM64 APK** > **Run workflow**. Workflow chạy Cargo-ndk, tạo thư viện ARM64 thật và tạo debug-signed APK.
4. Khi build thành công, tải artifact `SafeMeet-ARM64-Android-debug-APK` > giải nén để lấy `app-debug.apk`.
5. Chuyển APK vào Samsung qua USB/Drive/Quick Share và mở `My Files` > APK > Install. Android có thể yêu cầu bật cài đặt từ nguồn đã chọn. Chỉ cài file được build từ repository của chính anh.
6. Mở `SafeMeet ARM64 Benchmark` > chọn 300 iterations > **RUN BENCHMARK**. Chờ kết quả hiện trên màn hình; nhấn **EXPORT CSV** và **EXPORT JSON** để lưu vào Downloads. Gửi hai file kết quả về cuộc trò chuyện.

**Không cần root, không cần Termux.** Build debug APK ký bằng khóa thử nghiệm; **không sử dụng để phát hành thương mại**.

## Build trên Mac Intel (vẫn tạo ARM64 Android APK, dù Mac là x86_64)

Mac Intel có thể **cross-compile** Android ARM64. Cài Android Studio và Android SDK Platform 35, Build Tools 35.0.0, Android NDK 27.2.12479018, JDK 17, Rust và Gradle 8.9. Sau đó:

```bash
export ANDROID_HOME="$HOME/Library/Android/sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
bash scripts/build_on_mac.sh
```

APK nếu build thành công ở `android/app/build/outputs/apk/debug/app-debug.apk`.

## Nội dung benchmark thực

`native/src/measurements.rs` sử dụng trực tiếp mô-đun policy của SafeMeet và cùng `PairwiseWorld` có sẵn trong `core/examples/support/mod.rs`. Đo:

- `create_commitment`: ML-DSA + Ed25519 ký bằng chứng PQ;
- `verify_bound_commitment`: xác thực bằng chứng với master key tin cậy;
- `sticky_plan_10/50/100_devices`: tạo phương án chia khóa có account-level PQ floor;
- `user_fallback_plan_10/50/100_devices`: baseline cùng đầu vào không có floor;
- `sticky_attack_plan_50_devices`: máy chủ giấu thiết bị PQ, xác nhận floor ngăn classical fallback;
- `pq_room_key_share_seal_open`: thực hiện thực tế seal/open room key qua mô hình kết nối cặp SafeMeet, giới hạn 100 lượt.

Ba warm-up mỗi phép đo; ứng dụng lưu model, phiên bản Android và mức pin/nhiệt độ trước và sau khi đo; thống kê median/p95/p99; xuất **toàn bộ thời gian mẫu microsecond** vào CSV. Không đo mạng, năng lượng, Synapse production hoặc latency của GUI. Không báo kết quả này là kiểm thử triển khai Matrix thực tế. Testbench có các thành phần **in-process** và chạy trong bộ nhớ, dù dùng primitive crypto và Rust code thật.

## Tính trung thực

Một lần chạy trên một chiếc Samsung chỉ là số liệu pilot; để đưa vào IEEE Communications Magazine cần ít nhất 5 lượt đo trên cùng cấu hình, ghi rõ số model, Android build, feature `production`, trạng thái pin, nhiệt độ, và phương thức lấy mẫu. Nếu vòng chạy cuối lỗi hoặc benchmark không ổn định, cần ghi nhận trung thực thay vì bỏ qua.

## Tổng hợp nhiều lần chạy

Sau khi lưu ít nhất 5 file CSV, trên Mac chạy `python3 scripts/summarize_runs.py run1.csv run2.csv run3.csv run4.csv run5.csv`. Chương trình ghi `summary_by_run.csv` và báo median giữa các lượt đo, tránh trộn tất cả mẫu làm một nhóm duy nhất.
