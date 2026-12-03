---
name: XTF-LiveBridge
description: Guarded read-only live process inspection for pointer validation (maps/read), thread-affinity deadlock diagnosis (wchan), and socket/FD inode ownership.
---

# XTF-LiveBridge (Advanced Tier)

**Quick start:** `/home/xtrcom/bin/xtforge live maps --pid <pid> --addr <0xVA>`

Bridge static RE addresses to live Linux `/proc/<pid>` truth without crashing the target or getting fooled by unlinked sockets and deadlocked threads.

## When to use
- Before dereferencing a static/computed pointer (`xtforge live maps` + `live read`).
- Diagnosing a hung/deadlocked thread (`xtforge live threads` inspects `comm` and `wchan`).
- Checking whether a Unix socket or file path still belongs to the running process's inode (`xtforge live fd`).

## Workflow
1. Validate whether a virtual address is mapped and readable in the target PID:
   ```sh
   /home/xtrcom/bin/xtforge live maps --pid 1234 --addr 0x107a41b20
   ```
2. Safely read bytes from a validated address via `process_vm_readv`:
   ```sh
   /home/xtrcom/bin/xtforge live read --pid 1234 --addr 0x107a41b20 --len 8
   ```
3. Inspect thread names and kernel wait channels (`wchan`) to spot lock/thread-affinity deadlocks:
   ```sh
   /home/xtrcom/bin/xtforge live threads --pid 1234
   ```
4. Verify a socket or file path still points to the same `(dev, ino)` held by the PID:
   ```sh
   /home/xtrcom/bin/xtforge live fd --pid 1234 --path /tmp/overlay.sock
   ```

## Guardrails
- `xtforge live` is strictly read-only (`process_vm_readv` and `/proc/<pid>` inspection).
- Never assume static `IMAGE_BASE` matches runtime ASLR without checking `live maps` first.
