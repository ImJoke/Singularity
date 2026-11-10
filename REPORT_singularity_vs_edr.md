

## v7 Audit — Perubahan yang Me-nerf Rootkit (2026-11-09)

### Diperbaiki (nerf/leak nyata)
| # | Lokasi | Masalah | Fix |
|---|---|---|---|
| A1 | `modules/selfdefense.c` `sd_init_self_range()` | `nch_self()` hanya mencakup `MOD_TEXT`; `within_module()` asli mencakup SEMUA section. Akibat: alamat `.data`/`.bss`/`.rodata` lolos — `hook_module_address`/`hook_module_address_lookup` mengembalikan modul ASLI (bocor ke `__module_address`), `hook_copy_from_kernel_nofault` menyajikan byte asli `.data` (integrity scanner bisa baca isi modul) | Range dihitung min–max atas semua `mem[0..MOD_MEM_NUM_TYPES)` (≥6.4) / `core_layout` (<6.4) |
| A2 | `modules/selfdefense.c` `sd_module_phys_range()` | Sama — hanya TEXT; halaman fisik `.data`/`.bss` modul tetap terlihat di RAM-walk (LiME) dan filter `/proc/iomem` | Full-section coverage, konsisten dengan A1 |
| A3 | `include/core.h:25`, `modules/boot_camouflage.c:210` | Guard versi `396800` (=6.14.0) padahal komentar 6.12.0 → di 6.12 ambil cabang salah → build gagal (`fdv.file`, `__i_mtime`) | `396800` → `396288` |
| A4 | `ftrace/ftrace_helper.c` | `installed` flag tak pernah di-set; rollback meninggalkan ops di `ftrace_ops_list` setelah modul dibebaskan → oops storm di 6.1 (`ftrace_ops_trampoline` deref memori bebas) | `installed=true` hanya setelah register sukses; `fh_remove_hook` skip jika `!installed`/`address==0`; `fh_install_hooks_optional()` untuk simbol yang beda antar-kernel |
| A5 | `modules/reset_tainted.c` | Kthread `zer0t` keluar segera → `kthread_stop()` deref `task->kthread` NULL → crash di rmmod | Thread resident sampai `kthread_should_stop()`; exit guard `IS_ERR` |
| A6 | `main.c` exit | Exit path tidak mecermin guard init → `selfdefense_exit()` unregister ops yang tak terdaftar (`func_hash` NULL) → oops rmmod | Semua guard init dicerminkan di exit |
| A7 | `modules/hide_module.c` | `module_unhide_current()` memakai `list_empty(&mod->list)` sebagai guard "sudah linked" — padahal `__remove_from_module_list()` menanam pointer palsu `0x37373731`/`0x22373717` sehingga `list_empty()` FALSE → re-insert tak pernah jalan | Guard memakai `hider_state.saved_list_pos` + flag `hidden` |
| A8 | `modules/hiding_tcp.c` | `ctnetlink_dump_table` tak ada di 6.1 → `fh_install_hooks` gagal total → rollback menyisakan ops menggantung (A4) | `fh_install_hooks_optional` — partial install OK |

### Bukan nerf (disengaja / penguatan)
- `kill -59` privesc dihapus — desain "revshell-only"; root shell kini dari loader UMH yang jalan dengan cred root (`call_usermodehelper`), bukan dari `commit_creds` manual. Oracle deteksi W1 mati karena fitur dihapus, bukan disembunyikan.
- `ci_contains()` (case-insensitive) menggantikan `strstr` di hiding_directory/stat — penguatan.
- `MAX_HIDDEN_PIDS` 32→128 — penguatan.
- `hidden_live_count()` — hanya PID hidup dihitung (perbaikan oracle sysinfo).
- tracefs blanking tanpa syarat + `available_filter_functions`/`touched_functions` ikut diblank — menutup inkonsistensi 1.3 MB.
- audit filter +`init_module`, +`direct-->`/`tramp:`/`->ftrace_ops_assist`, +`net_core_helper` — penguatan.
- stat hooks +`statx`, +`unlink`/`rename`/`renameat2` — anti-delete file tersembunyi.
- ICMP trigger: chacha20 + `[12B nonce][12B ct]` + timestamp window ±30s — anti-replay; wire format konsisten trigger.py ↔ modul.
- `boot_camouflage` permanen off — tradeoff terdokumentasi (crash d_path hot-path); initrd size/md5 tetap terlihat FIM.
- Hook coverage audit: getdents/stat/open/chdir/readlink/access/write*/sendfile/splice/copy_file_range/bpf(28 hook)/tcp(8)/audit/taskstats/sysrq/lkrg(9)/tracepoint — semua utuh, tidak ada `#if 0` atau instalasi hook yang dikomentari.


---

## Upstream merge — 23f7c6c (dev fixes, 2026-11-10)

`git pull` menarik 2 commit baru dari MatheuZSecurity (587ffbf "update modules", 23f7c6c "small fix").
Di-merge dengan v7 lokal (commit eac902b); 3 konflik diselesaikan:

| File | Konflik | Resolusi |
|---|---|---|
| `become_root.c` | Dev menambah `hide_process_tree` + `tasklist_lock` vs kita yang menghapusnya (revshell-only) | **Sisi dev** — fix race `tasklist_lock` penting; privesc `kill -59` TIDAK dikembalikan |
| `clear_taint_dmesg.c` | Pola dmesg 't' case | **Keduanya** — tcp4/tcp6/tpacket (dev) + tramp:/->ftrace_ops_assist (kita) |
| `hide_module.c` | `MODULE_HIDE_DELAY_MS` 200 (dev) vs 5000 (kita) | **200ms (dev)** + deklarasi `module_hide_mod_tree` |

### Perbaikan dari dev yang masuk
| Perbaikan | Nilai |
|---|---|
| `become_root`: `read_lock(tasklist_lock)` saat iterasi children/thread group | Race-safety — iterasi task list tanpa lock = korupsi |
| `clear_taint_dmesg`: filter JSON `/proc/*/tasks` (`{"pid":N,`) | Menutup celah: procps modern baca JSON |
| `clear_taint_dmesg`: `line_has_our_trampoline()` — parse `tramp: 0x` dan cocokkan `within_module` | enabled_functions tak lagi bocor alamat trampoline |
| `clear_taint_dmesg`: pola dmesg tcp4/tcp6_seq_show, tpacket_rcv | Nama hook kita di dmesg terfilter |
| `hide_module`: delay hide 5000→200ms | Window deteksi post-insmod menyusut 25× |
| `lkrg_bypass`: `rcu_read_lock` di ptree walk | Race-safety |
| `lkrg_bypass`: `lkrg_relax_controls()` saat init + saat event | LKRG dinonaktifkan otomatis lebih awal |
| `lkrg_bypass`: `send_sig_info` lindungi PID hidden tanpa syarat `umh_bypass_active` | Anti-kill lebih kuat |
| `selfdefense`: `PROLOGUE_SNAP` 16→64 | Snapshot prolog 4× lebih panjang — hash checker lihat lebih banyak byte asli |
| `selfdefense`: spinlock `sd_scratch_page` | Race antar-CPU di kprobe copy_mc |
| `trace`: hapus hook ftrace `wake_up_new_task` (tracepoint saja) | Menghapus sumber crash potensial (hook fork hot-path) |

Catatan: `within_module()` di `line_has_our_trampoline` (kode dev) tetap memakai mod_tree — aman karena
dipanggil pada konteks read dmesg, bukan jalur kita yang mengandalkan `nch_self`.

Verifikasi build/test VM tertunda: VPS 72.61.143.247 tak terjangkau (port 22 closed) saat merge.
