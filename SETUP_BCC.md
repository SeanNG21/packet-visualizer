# Setup BCC (BPF Compiler Collection)

## Vấn đề hiện tại
```
ModuleNotFoundError: No module named 'bcc'
Socket.IO 404 errors - backend không thể start
```

## Giải pháp: Cài đặt BCC

### Option 1: Ubuntu/Debian (Recommended)
```bash
# Update package list
sudo apt-get update

# Install BCC tools and Python bindings
sudo apt-get install -y \
    python3-bpfcc \
    bpfcc-tools \
    linux-headers-$(uname -r) \
    libbpfcc \
    libbpfcc-dev

# Verify installation
python3 -c "from bcc import BPF; print('✓ BCC installed successfully!')"
```

### Option 2: Docker/Container Environment
If running in a container, you need:
```bash
# Install BCC in container
apt-get update && apt-get install -y \
    python3-bpfcc \
    bpfcc-tools \
    linux-headers-generic

# Mount host's kernel headers
docker run -v /usr/src:/usr/src:ro -v /lib/modules:/lib/modules:ro ...
```

### Option 3: From Source (If packages unavailable)
```bash
# Install dependencies
sudo apt-get install -y \
    bison build-essential cmake flex git \
    libedit-dev libllvm14-dev libclang-14-dev \
    python3 zlib1g-dev libelf-dev libfl-dev \
    python3-setuptools python3-distutils

# Clone and build BCC
git clone https://github.com/iovisor/bcc.git
cd bcc
mkdir build && cd build
cmake ..
make -j$(nproc)
sudo make install
```

## Sau khi cài BCC

### 1. Verify BCC installation
```bash
cd /home/user/nft-tracer-app/backend
python3 -c "from bcc import BPF; print('✓ BCC OK')"
```

### 2. Test BPF program compilation
```bash
python3 << 'EOF'
from bcc import BPF

with open('ebpf/full_tracer.bpf.c', 'r') as f:
    bpf_code = f.read()

print("[*] Compiling BPF program...")
bpf = BPF(text=bpf_code)
print("✓ BPF program compiled successfully!")
bpf.cleanup()
EOF
```

### 3. Start backend
```bash
cd /home/user/nft-tracer-app/backend
sudo python3 app.py
```

Expected output:
```
======================================================================
KERNEL PACKET TRACER - FULL MODE + REALTIME VISUALIZATION
======================================================================
BCC: ✓
Realtime: ✓
Kernel: 6.x.x
...
[✓] Realtime visualization module loaded
[*] Server running on http://0.0.0.0:5000
```

## Troubleshooting

### Issue: "Operation not permitted" when loading BPF
```bash
# Run with sudo
sudo python3 app.py
```

### Issue: "kernel headers not found"
```bash
# Install kernel headers
sudo apt-get install -y linux-headers-$(uname -r)
```

### Issue: Socket.IO still 404
```bash
# Check if realtime module loaded
grep "Realtime" backend_startup_log.txt

# Should see:
# [✓] Realtime visualization module loaded
```

### Issue: BPF compilation errors
```bash
# Check kernel version compatibility
uname -r  # Should be >= 4.18 for full eBPF support

# Verify BPF is enabled
ls /sys/kernel/debug/tracing/kprobe_events || echo "BPF tracing not available"
```

## Quick Start After BCC Installation

```bash
cd /home/user/nft-tracer-app/backend

# Install Python dependencies
pip3 install flask flask-cors flask-jwt-extended flask-sqlalchemy flask-socketio python-socketio psutil

# Start backend (needs sudo for BPF)
sudo python3 app.py

# In another terminal, test
curl http://localhost:5000/api/health
```

## References
- BCC GitHub: https://github.com/iovisor/bcc
- BCC Installation Guide: https://github.com/iovisor/bcc/blob/master/INSTALL.md
- eBPF Requirements: https://ebpf.io/what-is-ebpf#requirements
