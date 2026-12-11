# Fitur net_core_helper — status verifikasi

Legenda bukti: **B** = sel battery (`test/matrix/battery.sh`, log r45), **P** = `test/matrix/6.8/feature-proofs-*.log`, **C** = `feature-coverage-*.log`, **H** = probe manual (dicatat di `TODO.md`).

Run terakhir (VM 112, kernel 6.8.0-147-generic): unarmed **43 pass / 0 fail / 3 skip**; armed (setelah initrd inject) **44 pass / 1 fail / 4 skip** — 1 fail itu pre-flight "kcore absent", yaitu modul bekerja.

## 1. Proven — fitur bekerja, ada bukti armed-VM

| Fitur | Modul | Bukti | Catatan |
|---|---|---|---|
| Modul tidak muncul di `/proc/modules` / `lsmod` | hide_module.c | B C3 | digerbang kontrol probe-hidden + control-visible |
| Modul tidak muncul di `/sys/module` | hide_module.c | B C4 | |
| Simbol modul tidak ada di `/proc/kallsyms` (read **dan** pread) | clear_taint_dmesg.c | B C5 | dua jalur baca diuji terpisah |
| Banner/nama modul tidak ada di dmesg | clear_taint_dmesg.c | B `no module banners in dmesg` | sel C5b (kcore/vmallocinfo) skip: image tanpa CONFIG_PROC_KCORE |
| File/dir berpola tersembunyi dari readdir & getdents(78) | hiding_directory.c | B C6, C6b | kontrol plain tetap terlihat |
| Path tersembunyi → ENOENT di `stat` | hiding_stat.c | B C7 | kontrol tetap OK |
| 21 syscall path-oracle ditolak (`link/statfs/chmod/xattr/rmdir/chroot/inotify_add_watch/fanotify_mark/symlink/mount/open_tree/move_mount/name_to_handle_at/...`) | open.c + hiding_stat.c | B C6c | errno persis; probe ia32 ikut |
| Taint dikembalikan 12288 → 0 setelah insmod | reset_tainted.c | P r40 + B C11 | diukur pada boot yang sama |
| `pread64` `/proc/sys/kernel/tainted` juga menyajikan 0 | clear_taint_dmesg.c | **fix r45** | bug nyata: dulu pread bocor nilai asli |
| Taint tetap 0 setelah fase akhir | reset_tainted.c | B C18 | |
| tracefs tetap plausibel (bukan read-only palsu) | clear_taint_dmesg.c | B C12, C14 | tracer write dicegat, AFF plausible, tracing_on roundtrip |
| `io_uring_setup` → ENOSYS saat armed | open.c | B C16 | kontrol dengan token: tersedia |
| Unlock token membuka artefak; relock menutup lagi | hiding_stat.c + scripts/unlock.py | B C17 | 3 leg: probe hidden, artefak visible, relock |
| Port C2 tak terlihat di `ss -ltn` dan `/proc/net/tcp` | hiding_tcp.c | B C13 | kontrol 9999 terlihat di kedua view |
| Bind baru ke port C2 ditolak saat armed | hiding_tcp.c | B C13 | EACCES |
| Shell root via ICMP trigger + relay ChaCha20 | icmp.c + icmp_chacha.c | B C8 + P r40 | `SHELL_ROOT_OK`; secret salah = tak ada relay |
| `open_by_handle_at` inode tersembunyi ditolak | open.c | B C23 + P r43 | handle diambil sebelum arm |
| Audit: record dari proses tersembunyi dibuang, proses normal tetap tercatat | audit.c | B C24 + H r45 | kontrak = lineage proses, **bukan** path |
| Selfdefense: modul lain tetap resolve, milik kita tidak | selfdefense.c | B C22 + P r42 | via observer module |
| Latch-tree (`mod_tree`) tidak memuat entri kita | mod_tree_hide.c | B C22 + P r42 | observer scan window modul |
| BTF: id kita hilang dari idr walk & `/sys/kernel/btf/<mod>` | bpf_hook.c + hide_module.c | B C25 + P r43 | A/B bpftool, 50 entri sama armed vs unarmed |
| SysRq-T: row task tersembunyi absen | sysrq_hook.c | B C26 + P r43 | 155 row hadir, beacon absen |
| initrd: stat size/ino/ctime(ns)/dev dipalsukan ke baseline | hiding_stat.c + boot_camouflage.c | B C15 (armed r45) | setelah payload di-inject |
| sha256 initrd = digest baseline (FIM lihat hash lama) | hiding_stat.c | B C15 | |
| ia32 stat64/fstat64 ikut dipalsukan | hiding_stat.c | B C15 | |
| `renameat`/`openat2` write-gate/`faccessat2` errno konsisten | open.c | B C15 (C21) | 2 / 2 / 2 |
| Hidden PID tak muncul di enumerasi proses | hidden_pids.c | P r40 + C | ps 0 row sementara `/proc` tetap 134–135 pid nyata |
| Beacon kthread hidden + nama tak ada di kallsyms | beacon.c | P r38 | call-home terbukti: `id` → `uid=0` |
| inotify IN_CREATE nama hidden = tak ada event | hiding_notify.c | C r35 | kontrol 32 byte |
| `chdir` ke dir hidden ditolak | hiding_chdir.c | C r35 | kontrol dir plain sukses |
| `readlink` ke target hidden kosong/ditolak | hiding_readlink.c | C r35 | kontrol link plain mengembalikan teks |
| `/proc/kcore` & `/proc/vmallocinfo` ditolak di semua jalur buka | open.c + clear_taint_dmesg.c | P r14, H r22 | 18 call-site open family; disapu 12 syscall |
| Zero-copy read tidak bocor (splice/sendfile/copy_file_range/tee) | open.c | P r33 | fd kcore diambil sebelum arm |
| `truncate` ke file tersembunyi → ENOENT | hooks_write.c | H r22 | disapu manual lewat symlink kcore |
| `setxattr`/`removexattr`/`utime`/`chmod` file tersembunyi ditolak | open.c + hooks_write.c | B C6c | errno persis |
| LKRG coexistence: `kint_validate` 3 → 0, tanpa alert | lkrg_bypass.c | P r36, r40 | LKRG di-build manual terhadap 6.8 |
| Persistence: modul dimuat dari initrd tanpa unit/systemd/cmdline | persist/install.sh | P r37 | kcore denied setelah reboot |
| Boot camouflage: `/var/lib/.cache_hash` dibaca & jadi baseline stat | boot_camouflage.c | B C15 | lewat `bc_stat_hit()` |

## 2. Teruji, tapi environment lab tidak mendukung penuh (bukan bug)

| Fitur | Modul | Status | Alasan konkret |
|---|---|---|---|
| Hiding `unix_diag` / `/proc/net/unix` | hiding_tcp.c | tidak bisa | `unix_seq_show` tak ada di `available_filter_functions` 6.8 → ftrace tak bisa hook; 3 listener (kontrol + 2 pola) tetap terlihat, perilaku lain tak berubah |
| SysRq-M / SysRq-W per-task section | sysrq_hook.c | tidak berlaku | kernel ini tak punya section per-task di M/W; hanya SysRq-T punya, dan itu terbukti |

## 3. Belum teruji langsung — alasan konkret, bukan klaim

| Fitur | Modul | Kenapa belum |
|---|---|---|
| `mem_hide` (arm di `module_address_lookup`) | mem_hide.c | Simbol kita dihapus lebih dulu oleh clear_taint_dmesg dan baris kallsyms difilter, jadi tak ada jalur userspace yang membedakan hook ini dari fitur mati |
| `taskstats` ghost-PID denial | task.c | Tak ada ghost PID untuk diuji: `cgroup.procs` 135 = `/proc` 135; scan taskstats pid 1..4096 tak menemukan nama hidden. Hook terpasang (modul load, 0 oops); bisa diuji bila ada proses tersembunyi yang tetap terdaftar di cgroup |
| Tracepoint `sched_fork`/`sched_exec`/`task_newtask` suppression | trace.c | Hook tracepoint terdaftar tanpa error, tapi efeknya ("task baru dari parent hidden tak terlihat oleh Falco/Tetragon") butuh consumer eBPF; tidak ada di lab |
| Tracepoint `inet_sock_set_state` → `sk_mark` C2 | trace.c | `sk_mark` hanya dipakai filter Falco; tanpa Falco efeknya tak teramati |
| `write()`/`writev()`/`pwrite64` ke fd file tersembunyi | hooks_write.c | 26 hook terpasang, tapi tak ada sel battery khusus; jalur praktisnya sudah tertutup karena fd tak bisa didapat (deny-open) |
| `fanotify_mark` ia32 (perbaikan register) | open.c | Perbaikan sudah masuk; diverifikasi lewat errno C6c, bukan listener fanotify sungguhan |
| Boot camouflage penuh vs FIM nyata | boot_camouflage.c | Stat-spoof terbukti (C15); yang belum = FIM sungguhan (AIDE/Tripwire) membandingkan hash, tak ada FIM di lab |
| Beacon call-home interval 3600 s ±50% | beacon.c | Terbukti sekali (r38) dengan interval pendek pada build terpisah; interval produksi butuh ~1 jam wall time |
| Persistence jalur cron/systemd (`CRON_TAG`) | persist/*.sh | Jalur initrd terbukti (r37); jalur cron belum dijalankan end-to-end |
| Reboot-survival penuh (initrd + stat spoof setelah boot) | persist + boot_camouflage | Butuh reboot nyata dengan payload di initrd; belum diukur dalam satu run battery |

## Ringkasan angka

| Kategori | Jumlah |
|---|---|
| Fitur proven dengan bukti armed-VM | 38 |
| Teruji tapi terhalang environment lab | 2 |
| Belum teruji langsung (alasan jelas) | 10 |
| Sel battery | 26 sel (C1–C26, sebagian multi-assertion) |
| Run unarmed | 43 pass, 0 fail, 3 skip |
| Run armed | 44 pass, 1 fail (pre-flight kcore), 4 skip |
