#!/bin/bash
# Fix for kernel headers compilation error in Docker container
# Issue: Container has kernel 4.4.0 but headers for 6.8.0-87-generic
# Missing: generated/autoconf.h and utsrelease.h

set -e

HEADERS_DIR="/usr/src/linux-headers-6.8.0-87-generic"
GENERATED_DIR="${HEADERS_DIR}/include/generated"

echo "[*] Fixing kernel headers for eBPF/BCC compilation..."

# Create generated directory if not exists
sudo mkdir -p "${GENERATED_DIR}"

# Create minimal autoconf.h
cat > /tmp/autoconf.h << 'EOF'
/* Minimal autoconf.h for BCC/eBPF compilation */
#ifndef __GENERATED_AUTOCONF_H
#define __GENERATED_AUTOCONF_H

#define CONFIG_64BIT 1
#define CONFIG_X86_64 1
#define CONFIG_NET 1
#define CONFIG_INET 1
#define CONFIG_IPV6 1
#define CONFIG_NETFILTER 1
#define CONFIG_NF_CONNTRACK 1
#define CONFIG_NF_TABLES 1
#define CONFIG_HAVE_EBPF_JIT 1

#endif
EOF

# Create utsrelease.h
cat > /tmp/utsrelease.h << 'EOF'
#define UTS_RELEASE "4.4.0"
#define LINUX_VERSION_CODE 262144
EOF

# Copy files
sudo cp /tmp/autoconf.h "${GENERATED_DIR}/autoconf.h"
sudo cp /tmp/utsrelease.h "${GENERATED_DIR}/utsrelease.h"

# Verify
if [ -f "${GENERATED_DIR}/autoconf.h" ] && [ -f "${GENERATED_DIR}/utsrelease.h" ]; then
    echo "[✓] Kernel headers fixed successfully!"
    echo "[✓] Created: ${GENERATED_DIR}/autoconf.h"
    echo "[✓] Created: ${GENERATED_DIR}/utsrelease.h"
    exit 0
else
    echo "[✗] Failed to create kernel headers"
    exit 1
fi
