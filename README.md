# The Phantom & Memory Hunter

This is my personal Linux kernel research project (tested on bare-metal Ubuntu, Kernel `6.8` x86-64). 
The goal is to understand how a kernel module can hide files and processes from the OS, and then build an external C++ memory forensics tool (`The Memory Hunter`) to catch it by analyzing raw physical RAM.

*(Note: Built strictly for learning and defensive security research on my own machine).*

---

## What's in this repo so far?
1. **Mapping kernel structures for forensics** — grabbing runtime symbols and struct offsets needed later by `The Memory Hunter` to parse raw RAM.
2. **Hiding files (`phantom.ko`)** — hooking `getdents64` via `ftrace` to see how user-space tools like `ls` can be tricked.
3. **Next up:** Hiding running processes (`DKOM`) and building the C++ memory scanner to detect both the syscall hook and hidden processes from a RAM dump.

---

## Step 1: Mapping Kernel Memory for Forensics (`The Memory Hunter`)

To analyze a raw physical memory dump later from the outside, my C++ forensics tool needs to know how the kernel lays out its structures in memory. Because KASLR randomizes kernel addresses on every boot, I extracted the baseline virtual addresses and struct offsets from my running system first.

*(Note: This step is for external memory parsing and process analysis — file hiding in Step 2 resolves its target dynamically at runtime).*

### 1. Getting Runtime Kernel Anchors (`/proc/kallsyms`)
I checked `/proc/kallsyms` as `root` to get the virtual addresses of `_text` (start of kernel code), `init_task` (process 0, head of the process list), `init_top_pgt` (root page table for address translation), and `__x64_sys_getdents64`:

```bash
sudo cat /proc/kallsyms | grep -E " _text$| init_task$| init_top_pgt$| __x64_sys_getdents64$"
```

![My terminal output from /proc/kallsyms](docs/images/kallsyms.png)


### 2. Checking `task_struct` Offsets (`pahole`)
Kernel struct layouts change between versions, so hardcoding offsets causes crashes or wrong reads. I used `pahole` to find the exact byte offsets inside `struct task_struct` on Kernel 6.8:

```bash
pahole -C task_struct /sys/kernel/btf/vmlinux | grep -E "tasks;|pid;|comm\[|children;|sibling;|real_parent;"
```

![Exact offsets inside task_struct on my machine](docs/images/struct_task.png)

From this output, I noted the offsets my C++ tool will use to walk processes in RAM:
- `tasks` (`list_head`) at offset `2256` (the main doubly-linked list of processes).
- `pid` at offset `2464`.
- `children` (`2496`) and `sibling` (`2512`) (the parent-child tree links).
- `comm` at offset `3008` (the 16-byte process name).

---

## Step 2: Hiding Files by Hooking `getdents64`

When you run `ls`, it invokes the `getdents64` syscall (#217 on x86-64). The kernel reads the directory and fills a user-space buffer with `struct linux_dirent64` records.

Instead of modifying the read-only `sys_call_table` or disabling CPU write-protection (`CR0`), I used `ftrace` to redirect `__x64_sys_getdents64` to my own handler.

### 1. Resolving `kallsyms_lookup_name` at Runtime
Since Linux 5.7, `kallsyms_lookup_name` is no longer exported to modules. To find `__x64_sys_getdents64` dynamically when the module loads, I registered a temporary `kprobe` on `"kallsyms_lookup_name"`, read its address from `kp.addr`, and immediately unregistered the probe:

```c
struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
register_kprobe(&kp);
lookup_fn = (kallsyms_lookup_name_t)kp.addr;
unregister_kprobe(&kp);
```

### 2. Hijacking RIP with `ftrace` and Filtering `ls`
In modern x86-64 kernels, syscall handlers receive a single pointer (`const struct pt_regs *regs`) holding the saved CPU registers from user space.

When `ls` runs:
1. `ftrace` triggers at the entry of `__x64_sys_getdents64` and calls my thunk (`fh_ftrace_thunk`).
2. It checks `!within_module(parent_ip, THIS_MODULE)` so it doesn't hook my own calls and trigger an infinite loop.
3. It overwrites `regs->ip` (RIP) to jump to `hook_getdents64`.
4. Inside `hook_getdents64`, I call the original `orig_getdents64(regs)` to get the real directory entries, copy the buffer with `copy_from_user`, strip out any entry starting with `"phantom_"` using `memmove`, and copy the filtered buffer back with `copy_to_user`.

*(Filtering `phantom_*` entries out of the `linux_dirent64` buffer)*

### 3. Testing It on My Machine
I created two files (`phantom_secret.txt` and `normal_file.txt`) and loaded `phantom.ko` to verify that `ls` omits the secret file while the file remains intact on disk:

```bash
# 1. Create test files
touch phantom_secret.txt normal_file.txt
echo "secret data" > phantom_secret.txt
ls

# 2. Build and load the module
make
sudo insmod phantom.ko

# 3. Verify hiding: phantom_secret.txt disappears from ls, yet cat still reads it
ls
cat phantom_secret.txt

# 4. Unload the module and verify it reappears
sudo rmmod phantom
ls
```

![Its work](docs/images/ls.png)
