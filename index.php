<?php
/*
================================================================================
 QEMU·FARM — single-file hypervisor panel
--------------------------------------------------------------------------------
 • Multi-user accounts (argon2id hashes, sessions, CSRF, admin/tenant roles)
 • SQLite vault encrypted at rest (AES-256-GCM, PBKDF2-derived key)
 • QEMU orchestration: qcow2 disks, KVM/TCG, serial + QMP sockets, pidfiles
 • Power control via QMP (powerdown / reset / kill), ssh host-forward ports
 • Browser console bridged over the serial socket (poll + keystroke relay)
 • Automatic SIMULATION backend when qemu isn't installed (fake shell, same UI)

 QUICKSTART
   1. Edit $CONFIG below — at minimum change 'master_passphrase'.
   2. php -S 0.0.0.0:8080 farm.php
   3. First registered account becomes admin.

 REQUIREMENTS: PHP 8.1+, openssl, pdo_sqlite. For real VMs: qemu-system-x86_64
 + qemu-img, and permission to run them (KVM needs /dev/kvm access).
 Guest images should have a serial console (console=ttyS0) to be usable here.

 NOTE: the vault is decrypted into a 0600 temp file for the lifetime of each
 request, then re-encrypted on shutdown. Run behind HTTPS in production.
================================================================================
*/

declare(strict_types=1);
error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');

const APP_VER = '1.0.0';

$CONFIG = [
    'data_dir'         => __DIR__ . '/farmdata',      // vault + disks + sockets
    'master_passphrase'=> 'CHANGE-ME-please',          // <-- CHANGE THIS
    'sim'              => 'auto',                      // auto | force | off
    'iso_dir'          => __DIR__ . '/isos',           // <os>.iso auto-attached
    'qemu_bin'         => 'qemu-system-x86_64',
    'qemu_img'         => 'qemu-img',
    'max_vms_per_user' => 8,
];

/* ============================== BOOT ===================================== */

session_name('qfarm_sid');
session_set_cookie_params([
    'lifetime' => 0, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax',
    'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
]);
session_start();

init_data_dir();
$GLOBALS['lock_fp'] = acquire_lock();          // serialize writers (vault safety)
cleanup_stale_tmp();
db_load();                                      // decrypt vault -> $pdo
register_shutdown_function('db_save_shutdown');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    api_dispatch();
} else {
    render_frontend();
}

/* ========================= INFRA / CRYPTO ================================= */

function cfg(string $k) { return $GLOBALS['CONFIG'][$k]; }

function init_data_dir(): void {
    foreach ([cfg('data_dir'), cfg('data_dir').'/sock', cfg('iso_dir')] as $d) {
        if (!is_dir($d)) @mkdir($d, 0700, true);
    }
}

function acquire_lock() {
    $fp = fopen(cfg('data_dir').'/.lock', 'c');
    if ($fp) flock($fp, LOCK_EX);
    return $fp;
}

function cleanup_stale_tmp(): void {
    foreach (glob(cfg('data_dir').'/plain_*.db') ?: [] as $f) {
        if (filemtime($f) < time() - 3600) @unlink($f);
    }
}

function derive_key(): string {
    $saltFile = cfg('data_dir').'/.salt';
    if (is_file($saltFile)) $salt = (string)file_get_contents($saltFile);
    else { $salt = random_bytes(16); file_put_contents($saltFile, $salt, LOCK_EX); @chmod($saltFile, 0600); }
    return hash_pbkdf2('sha256', cfg('master_passphrase'), $salt, 120000, 32, true);
}

function vault_path(): string { return cfg('data_dir').'/vault.enc'; }

function db_load(): void {
    $tmp = cfg('data_dir').'/plain_'.bin2hex(random_bytes(6)).'.db';
    if (is_file(vault_path())) {
        $raw = (string)file_get_contents(vault_path());
        if (substr($raw, 0, 4) !== 'QFE1') die('vault: bad format');
        $iv  = substr($raw, 4, 12);
        $tag = substr($raw, 16, 16);
        $ct  = substr($raw, 32);
        $plain = openssl_decrypt($ct, 'aes-256-gcm', derive_key(), OPENSSL_RAW_DATA, $iv, $tag);
        if ($plain === false) die('vault: wrong passphrase or corrupt store');
        file_put_contents($tmp, $plain, LOCK_EX);
        $GLOBALS['db_hash'] = sha1($plain);
    } else {
        file_put_contents($tmp, '');
        $GLOBALS['db_hash'] = '';
    }
    @chmod($tmp, 0600);
    $GLOBALS['db_tmp'] = $tmp;
    $pdo = new PDO('sqlite:'.$tmp);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=DELETE; PRAGMA foreign_keys=ON;');
    $pdo->exec('CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
        pass_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT "user",
        created_at INTEGER NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS vms (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        name TEXT NOT NULL, os TEXT NOT NULL, vcpu INTEGER NOT NULL,
        ram_mb INTEGER NOT NULL, disk_gb INTEGER NOT NULL,
        backend TEXT NOT NULL, state TEXT NOT NULL DEFAULT "stopped",
        pid INTEGER, serial_sock TEXT, qmp_sock TEXT,
        started_at INTEGER, created_at INTEGER NOT NULL, sim_state TEXT)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
        username TEXT, msg TEXT NOT NULL, ts INTEGER NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS login_fail (k TEXT NOT NULL, ts INTEGER NOT NULL)');
    $GLOBALS['pdo'] = $pdo;
}

function db(): PDO { return $GLOBALS['pdo']; }

function db_save_shutdown(): void {
    if (!empty($GLOBALS['db_released'])) return;      // already saved + unlocked by db_release()
    try {
        unset($GLOBALS['pdo']);                       // release sqlite handle
        $tmp = $GLOBALS['db_tmp'] ?? null;
        if ($tmp && is_file($tmp)) {
            $plain = (string)file_get_contents($tmp);
            if (sha1($plain) === ($GLOBALS['db_hash'] ?? null)) {   // nothing changed: no re-encryption, no write
                @unlink($tmp);
                if (!empty($GLOBALS['lock_fp'])) { flock($GLOBALS['lock_fp'], LOCK_UN); fclose($GLOBALS['lock_fp']); $GLOBALS['lock_fp'] = null; }
                return;
            }
            $iv  = random_bytes(12);
            $tag = '';
            $ct  = openssl_encrypt($plain, 'aes-256-gcm', derive_key(), OPENSSL_RAW_DATA, $iv, $tag);
            $blob = 'QFE1'.$iv.$tag.$ct;
            $t = vault_path().'.tmp';
            file_put_contents($t, $blob, LOCK_EX);
            @chmod($t, 0600);
            rename($t, vault_path());
            @unlink($tmp);
        }
        if (!empty($GLOBALS['lock_fp'])) { flock($GLOBALS['lock_fp'], LOCK_UN); fclose($GLOBALS['lock_fp']); $GLOBALS['lock_fp'] = null; }
    } catch (Throwable $e) { error_log('vault save failed: '.$e->getMessage()); }
}

// Save the store and let other requests in BEFORE slow work (waiting for a VM, serial / screen I/O).
// Every request holds one global lock while it has the store open; without this one user's "stop"
// (up to 8 s) or a console poll froze the panel for everybody.
function db_release(): void {
    if (!empty($GLOBALS['db_released'])) return;
    db_save_shutdown();
    $GLOBALS['db_released'] = true;
}
// take the lock again and re-open the (possibly changed) store, e.g. to record "stopped" after a wait
function db_reacquire(): void {
    if (empty($GLOBALS['db_released'])) return;
    $GLOBALS['lock_fp'] = acquire_lock();
    db_load();
    $GLOBALS['db_released'] = false;
}

/* ============================== HELPERS =================================== */

class ApiError extends RuntimeException {}

function json_out(array $a): void {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($a);
    exit;
}

function log_ev(?int $uid, ?string $user, string $msg): void {
    $st = db()->prepare('INSERT INTO events (user_id, username, msg, ts) VALUES (?,?,?,?)');
    $st->execute([$uid, $user, $msg, time()]);
}

function current_user(): ?array {
    $uid = $_SESSION['uid'] ?? null;
    if (!$uid) return null;
    $st = db()->prepare('SELECT id, username, role FROM users WHERE id = ?');
    $st->execute([(int)$uid]);
    $u = $st->fetch();
    return $u ?: null;
}

function require_auth(): array {
    $u = current_user();
    if (!$u) throw new ApiError('authentication required');
    return $u;
}

function require_csrf(array $req): void {
    if (!hash_equals($_SESSION['csrf'] ?? '', (string)($req['csrf'] ?? ''))) {
        throw new ApiError('csrf check failed');
    }
}

function run_cmd(array $args): array {
    if (!function_exists('exec')) return ['ok' => false, 'out' => '', 'err' => 'exec() disabled'];
    $cmd = implode(' ', array_map('escapeshellarg', $args));
    $out = []; $code = 1;
    exec($cmd.' 2>&1', $out, $code);
    $txt = implode("\n", $out);
    return ['ok' => $code === 0, 'out' => $txt, 'err' => $txt];
}

function qemu_bin() {
    static $b = null;
    if ($b !== null) return $b;
    $b = false;
    if (function_exists('shell_exec')) {
        $p = trim((string)@shell_exec('command -v '.escapeshellarg(cfg('qemu_bin'))));
        if ($p !== '' && is_executable($p)) $b = $p;
    }
    return $b;
}

function qemu_img_bin() {
    static $b = null;
    if ($b !== null) return $b;
    $b = false;
    if (function_exists('shell_exec')) {
        $p = trim((string)@shell_exec('command -v '.escapeshellarg(cfg('qemu_img'))));
        if ($p !== '' && is_executable($p)) $b = $p;
    }
    return $b;
}

function backend_mode(): string {
    $m = cfg('sim');
    if ($m === 'force') return 'sim';
    if ($m === 'off')   return 'qemu';
    return (qemu_bin() && qemu_img_bin()) ? 'qemu' : 'sim';
}

function pid_alive(int $pid): bool {
    if ($pid <= 0) return false;
    if (function_exists('posix_kill')) return @posix_kill($pid, 0);
    if (function_exists('exec')) { @exec('kill -0 '.$pid.' 2>/dev/null', $o, $c); return $c === 0; }
    return false;
}

function kill_pid(int $pid, int $sig): void {
    if ($pid <= 0) return;
    if (function_exists('posix_kill')) { @posix_kill($pid, $sig); return; }
    if (function_exists('exec')) {
        $name = $sig === 9 ? 'KILL' : ($sig === 15 ? 'TERM' : (string)$sig);
        @exec('kill -'.$name.' '.$pid.' 2>/dev/null');
    }
}

function own_vm(array $me, int $id): array {
    $st = db()->prepare('SELECT * FROM vms WHERE id = ?');
    $st->execute([$id]);
    $vm = $st->fetch();
    if (!$vm || ((int)$vm['user_id'] !== (int)$me['id'] && $me['role'] !== 'admin')) {
        throw new ApiError('vm not found');
    }
    return $vm;
}

/* ======================= CONSOLE BUFFER =================================== */

// sim: the panel writes the console text itself. qemu: QEMU writes the guest's serial output into
// this file (chardev logfile) even while nobody watches; the old version only caught what the guest
// printed during the 0.2 s each poll was connected, everything else was lost.
function buf_path(array $vm): string {
    return cfg('data_dir').'/c_'.$vm['id'].(($vm['backend'] ?? '') === 'qemu' ? '.log' : '.buf');
}
function buf_read(array $vm, int $max = 16000): string {
    $p = buf_path($vm);
    if (!is_file($p)) return '';
    $size = filesize($p);
    $fp = fopen($p, 'rb');
    if (!$fp) return '';
    if ($size > $max) fseek($fp, $size - $max);
    $s = (string)stream_get_contents($fp);
    fclose($fp);
    return $s;
}
function buf_clear(array $vm): void {
    $p = buf_path($vm);
    if (is_file($p)) { $fp = fopen($p, 'c'); if ($fp) { ftruncate($fp, 0); fclose($fp); } }   // QEMU keeps appending
}
function buf_append(array $vm, string $s): void {
    if ($s === '') return;
    $p = buf_path($vm);
    if (($vm['backend'] ?? '') === 'qemu') {
        if (is_file($p) && filesize($p) > 4000000) buf_clear($vm);   // keep the log from growing forever
        file_put_contents($p, $s, FILE_APPEND | LOCK_EX);
        return;
    }
    $cur = is_file($p) ? (string)file_get_contents($p) : '';
    $cur .= $s;
    if (strlen($cur) > 16000) $cur = substr($cur, -10000);
    file_put_contents($p, $cur, LOCK_EX);
}

/* ======================= QEMU BACKEND ===================================== */

// QMP speaks one JSON object per line: wait for the greeting / the reply, skip async events.
// (The old reader waited for "QMP_capabilities", which the greeting never contains, so every
// command cost ~0.45 s of timeouts; far too slow for a live screen.)
function qmp_read($fp, float $budget = 2.0): ?array {
    $end = microtime(true) + $budget;
    while (microtime(true) < $end) {
        $line = fgets($fp);
        if ($line === false) { if (feof($fp)) return null; usleep(2000); continue; }
        $j = json_decode($line, true);
        if (!is_array($j) || isset($j['event'])) continue;
        return $j;
    }
    return null;
}
function qmp_open(string $sock) {
    if ($sock === '' || !file_exists($sock)) return null;
    $fp = @stream_socket_client('unix://'.$sock, $en, $es, 2.0);
    if (!$fp) return null;
    stream_set_timeout($fp, 2);
    $hello = qmp_read($fp);
    if (!isset($hello['QMP'])) { fclose($fp); return null; }
    fwrite($fp, json_encode(['execute' => 'qmp_capabilities'])."\n");
    $r = qmp_read($fp);
    if (!isset($r['return'])) { fclose($fp); return null; }
    return $fp;
}
function qmp_cmd($fp, array $cmd, float $budget = 3.0): array {
    fwrite($fp, json_encode($cmd)."\n");
    $r = qmp_read($fp, $budget);
    if ($r === null) return ['ok' => false, 'err' => 'no reply from monitor'];
    if (isset($r['error'])) return ['ok' => false, 'err' => (string)($r['error']['desc'] ?? 'error'), 'raw' => $r];
    return ['ok' => true, 'return' => $r['return'] ?? null];
}
function qmp_exec(string $sock, array $cmd): array {
    $fp = qmp_open($sock);
    if (!$fp) return ['ok' => false, 'err' => 'monitor unreachable'];
    $r = qmp_cmd($fp, $cmd);
    fclose($fp);
    return $r;
}

function serial_send(string $sock, string $input): bool {
    if ($input === '' || $sock === '' || !file_exists($sock)) return false;
    $fp = @stream_socket_client('unix://'.$sock, $en, $es, 1.0);
    if (!$fp) return false;
    fwrite($fp, $input);
    fflush($fp);
    usleep(30000);                                   // let QEMU take it before we hang up
    fclose($fp);
    return true;
}

function serial_io(string $sock, ?string $input, int $readMs = 220): string {
    $fp = @stream_socket_client('unix://'.$sock, $en, $es, 1.0);
    if (!$fp) return '';
    stream_set_blocking($fp, false);
    if ($input !== null && $input !== '') fwrite($fp, $input);
    $out = ''; $end = microtime(true) + $readMs / 1000;
    while (microtime(true) < $end) {
        $c = fread($fp, 8192);
        if ($c !== false && $c !== '') { $out .= $c; $end = microtime(true) + 0.15; }
        else usleep(20000);
    }
    fclose($fp);
    return $out;
}

function disk_path(array $vm): string { return cfg('data_dir').'/disk_'.$vm['id'].'.qcow2'; }

// QEMU refuses unix socket paths longer than ~107 bytes: with the panel in a deep folder no VM could
// start ("UNIX socket path ... is too long"). Then the sockets go to a short folder under /tmp.
function sock_dir(): string {
    $d = cfg('data_dir').'/sock';
    if (strlen($d) + 24 > 100) {
        $d = sys_get_temp_dir().'/qfarm-'.substr(sha1((string)realpath(cfg('data_dir'))), 0, 10);
        if (!is_dir($d)) @mkdir($d, 0700, true);
    }
    return $d;
}
function iso_for(array $vm): ?string {
    $iso = cfg('iso_dir').'/'.$vm['os'].'.iso';
    return is_file($iso) ? $iso : null;
}
// KVM makes VMs 10-50x faster than pure emulation (TCG); the old version never asked for it
function kvm_ok(): bool { return is_readable('/dev/kvm') && is_writable('/dev/kvm'); }
function accel_args(): array { return kvm_ok() ? ['-accel', 'kvm', '-cpu', 'host'] : ['-accel', 'tcg']; }

function qemu_start(array $vm, bool $fromIso = false): array {
    $bin = qemu_bin(); $img = qemu_img_bin();
    if (!$bin || !$img) throw new ApiError('qemu binaries not found — set sim=force or install qemu');
    $sd = sock_dir();
    $serial = "$sd/{$vm['id']}.serial"; $qmp = "$sd/{$vm['id']}.qmp"; $pf = "$sd/{$vm['id']}.pid";
    @unlink($serial); @unlink($qmp); @unlink($pf);

    $disk = disk_path($vm);
    if (!is_file($disk)) {
        $r = run_cmd([$img, 'create', '-f', 'qcow2', $disk, $vm['disk_gb'].'G']);
        if (!$r['ok']) throw new ApiError('disk create failed: '.substr($r['err'], 0, 160));
    }
    $args = [$bin, '-name', $vm['name'], '-m', $vm['ram_mb'].'M', '-smp', (string)$vm['vcpu'],
        '-drive', 'file='.$disk.',if=virtio,format=qcow2',
        '-netdev', 'user,id=n0,hostfwd=tcp:127.0.0.1:'.(22000 + (int)$vm['id']).'-:22',
        '-device', 'virtio-net-pci,netdev=n0',
        '-chardev', 'socket,id=ser0,path='.$serial.',server=on,wait=off,logfile='.buf_path($vm).',logappend=on',
        '-serial', 'chardev:ser0',
        '-qmp',    'unix:'.$qmp.',server,nowait',
        '-display', 'none', '-vga', 'std',            // no window, but a screen the panel can show
        '-usb', '-device', 'usb-tablet',              // absolute mouse for the screen view
        '-daemonize', '-pidfile', $pf];
    array_splice($args, 1, 0, accel_args());
    $iso = iso_for($vm);
    // disk first, CD second: a new (empty) disk falls through to the installer, an installed system
    // boots from disk. The old "-boot d" started the installer again on every start.
    if ($iso) array_push($args, '-cdrom', $iso, '-boot', $fromIso ? 'order=cd,once=d' : 'order=cd');
    elseif ($fromIso) throw new ApiError('no ISO for '.$vm['os'].' (expected '.cfg('iso_dir').'/'.$vm['os'].'.iso)');

    buf_clear($vm);
    buf_append($vm, "[farm] launching {$vm['name']} · ".(kvm_ok() ? 'KVM' : 'TCG emulation (no /dev/kvm access: slow)')
        .($iso ? ' · cd '.basename($iso).($fromIso ? ' (boot from CD)' : '') : '')."\r\n");
    $r = run_cmd($args);
    if (!$r['ok']) throw new ApiError('qemu launch failed: '.substr($r['err'], 0, 300));
    $pid = 0;
    for ($i = 0; $i < 20 && $pid <= 0; $i++) { usleep(50000); $pid = (int)@file_get_contents($pf); }
    if ($pid <= 0 || !pid_alive($pid)) throw new ApiError('qemu exited immediately — check iso/args');

    db()->prepare('UPDATE vms SET state="running", pid=?, serial_sock=?, qmp_sock=?, started_at=? WHERE id=?')
        ->execute([$pid, $serial, $qmp, time(), $vm['id']]);
    buf_append($vm, "[farm] qemu pid {$pid} · serial attached\r\n");
    return ['state' => 'running', 'pid' => $pid];
}

function qemu_power(array $vm, string $op): array {
    $pid = (int)$vm['pid'];
    $mark_stopped = function () use ($vm) {
        db()->prepare('UPDATE vms SET state="stopped", pid=NULL, started_at=NULL WHERE id=?')->execute([$vm['id']]);
    };
    switch ($op) {
        case 'start':
            return qemu_start($vm);
        case 'start_iso':
            return qemu_start($vm, true);
        case 'stop':
            qmp_exec((string)$vm['qmp_sock'], ['execute' => 'system_powerdown']);
            db_release();                                // others may use the panel while this VM shuts down
            $deadline = time() + 8;
            while (time() < $deadline && pid_alive($pid)) usleep(200000);
            if (pid_alive($pid)) kill_pid($pid, 15);
            db_reacquire();
            $mark_stopped();
            buf_append($vm, "\r\n[farm] powered off\r\n");
            return ['state' => 'stopped'];
        case 'reset':
            $r = qmp_exec((string)$vm['qmp_sock'], ['execute' => 'system_reset']);
            if (!$r['ok']) throw new ApiError('reset failed (monitor unreachable)');
            buf_append($vm, "\r\n[farm] hard reset\r\n");
            db()->prepare('UPDATE vms SET started_at=? WHERE id=?')->execute([time(), $vm['id']]);
            return ['state' => 'running'];
        case 'kill':
            kill_pid($pid, 9);
            usleep(200000);
            $mark_stopped();
            buf_append($vm, "\r\n[farm] killed (SIGKILL)\r\n");
            return ['state' => 'stopped'];
    }
    throw new ApiError('bad op');
}

/* ======================= SIMULATION BACKEND =============================== */

function sim_seed_state(array $vm): array {
    return [
        'cwd'   => '/root',
        'dirs'  => ['/root' => 1, '/etc' => 1, '/var' => 1, '/var/log' => 1, '/tmp' => 1],
        'files' => [
            '/root/readme.txt' => "Welcome to your simulated VPS.\nThis shell is emulated by the farm panel.",
            '/root/motd'       => 'simOS 1.0 — type help',
            '/etc/hostname'    => $vm['name'],
        ],
        'history' => [],
    ];
}

function sim_boot_text(array $vm): string {
    $n = $vm['name'];
    return
        "[    0.000000] QEMU Farm BIOS ".APP_VER." initializing\r\n".
        "[    0.021337] smpboot: {$vm['vcpu']} CPU(s) brought online\r\n".
        "[    0.084551] Memory: {$vm['ram_mb']}MB available\r\n".
        "[    0.190224] virtio_blk: [vda] {$vm['disk_gb']}GiB disk attached\r\n".
        "[    0.411008] EXT4-fs (vda1): mounted filesystem with ordered data mode\r\n".
        "[  OK  ] Started Serial Getty on ttyS0.\r\n".
        "[  OK  ] Reached target Multi-User System.\r\n\r\n".
        "simVPS '{$n}' login: root (automatic login)\r\n".
        "Welcome to simOS 1.0 — type 'help'\r\n\r\n".
        sim_prompt($vm, '/root');
}

function sim_prompt(array $vm, string $cwd): string { return 'root@'.$vm['name'].':'.$cwd.'# '; }

function sim_path(string $cwd, string $p): string {
    if ($p === '') return $cwd;
    $parts = explode('/', ($p[0] === '/') ? $p : $cwd.'/'.$p);
    $stack = [];
    foreach ($parts as $seg) {
        if ($seg === '' || $seg === '.') continue;
        if ($seg === '..') { array_pop($stack); continue; }
        $stack[] = $seg;
    }
    return '/'.implode('/', $stack);
}

function sim_run(array &$st, array $vm, string $line): array {
    $prompt = sim_prompt($vm, $st['cwd']);
    $line = trim($line);
    if ($line === '') return ['out' => $prompt];
    $st['history'][] = $line;
    if (count($st['history']) > 200) $st['history'] = array_slice($st['history'], -200);

    $redir = null; $target = null;
    if (preg_match('/^(.*?)\s*(>>|>)\s*(\S+)$/', $line, $m)) {
        $line = trim($m[1]); $redir = $m[2]; $target = $m[3];
    }
    $p = preg_split('/\s+/', $line) ?: [];
    $cmd = array_shift($p) ?? '';
    $cwd = $st['cwd'];
    $out = '';

    switch ($cmd) {
        case 'help':
            $out = "commands: help ls cd pwd cat echo touch mkdir rm uname whoami id date\n".
                   "          uptime free df top ps ping ip neofetch history clear\n".
                   "          reboot poweroff exit        (echo supports > and >>)";
            break;
        case 'clear':  return ['clear' => true, 'out' => $prompt];
        case 'pwd':    $out = $cwd; break;
        case 'whoami': $out = 'root'; break;
        case 'id':     $out = 'uid=0(root) gid=0(root) groups=0(root)'; break;
        case 'uname':  $out = 'Linux '.$vm['name'].' 6.1.0-farm-amd64 #1 SMP PREEMPT x86_64 GNU/Linux'; break;
        case 'date':   $out = date('D M j H:i:s T Y'); break;
        case 'uptime':
            $s = max(0, time() - (int)$vm['started_at']);
            $up = ($s > 86400) ? intdiv($s, 86400).'d '.gmdate('H:i', $s) : gmdate('H:i', $s);
            $out = ' '.date('H:i:s').' up '.$up.',  1 user,  load average: 0.08, 0.04, 0.01';
            break;
        case 'free':
            $tot = $vm['ram_mb']; $used = (int)($tot * 0.31);
            $out = "               total        used        free\n".
                   sprintf("Mem:     %10d    %10d    %10d", $tot, $used, $tot - $used);
            break;
        case 'df':
            $out = "Filesystem     Size  Used Avail Use% Mounted on\n".
                   sprintf("/dev/vda1      %3dG  1.2G  %3dG   2%% /", $vm['disk_gb'], $vm['disk_gb'] - 2);
            break;
        case 'top':
        case 'ps':
            $out = "  PID USER      %CPU %MEM COMMAND\n".
                   "    1 root       0.0  0.4 /sbin/init\n".
                   "   42 root       0.3  1.2 sshd: /usr/sbin/sshd\n".
                   "   57 root       0.0  0.8 -bash\n".
                   "   ".(random_int(60, 99))." root       0.0  0.3 ".$cmd." (this process)";
            break;
        case 'ls':
            $entries = [];
            foreach ($st['dirs'] as $d => $_) {
                if ($d !== $cwd && dirname($d) === (($cwd === '/') ? '/' : $cwd)) $entries[] = basename($d).'/';
            }
            foreach ($st['files'] as $f => $_) {
                if (dirname($f) === (($cwd === '/') ? '/' : $cwd)) $entries[] = basename($f);
            }
            sort($entries);
            $out = implode('  ', $entries);
            break;
        case 'cd':
            $dest = $p[0] ?? '/root';
            if ($dest === '~') $dest = '/root';
            $np = sim_path($cwd, $dest);
            if ($np === '/' || isset($st['dirs'][$np])) $st['cwd'] = $np;
            else $out = '-bash: cd: '.($p[0] ?? '').': No such file or directory';
            break;
        case 'cat':
            $f = sim_path($cwd, $p[0] ?? '');
            $out = isset($st['files'][$f]) ? $st['files'][$f] : '-bash: cat: '.($p[0] ?? '').': No such file';
            break;
        case 'echo':
            $out = implode(' ', $p);
            break;
        case 'touch':
            if (isset($p[0])) $st['files'][sim_path($cwd, $p[0])] = $st['files'][sim_path($cwd, $p[0])] ?? '';
            break;
        case 'mkdir':
            if (isset($p[0])) $st['dirs'][sim_path($cwd, $p[0])] = 1;
            break;
        case 'rm':
            $arg = $p[0] ?? '';
            if ($arg === '-r' || $arg === '-rf') $arg = $p[1] ?? '';
            $tp = sim_path($cwd, $arg);
            if (isset($st['files'][$tp])) unset($st['files'][$tp]);
            elseif (isset($st['dirs'][$tp])) {
                foreach (array_keys($st['dirs']) as $d) if ($d === $tp || str_starts_with($d, $tp.'/')) unset($st['dirs'][$d]);
                foreach (array_keys($st['files']) as $f) if (str_starts_with($f, $tp.'/')) unset($st['files'][$f]);
            } else $out = '-bash: rm: cannot remove \''.$arg.'\': No such file or directory';
            break;
        case 'ping':
            $h = $p[0] ?? 'localhost';
            $ip = ($h === 'localhost') ? '127.0.0.1' : '93.184.216.34';
            $out = "PING $h ($ip) 56(84) bytes of data.";
            for ($i = 1; $i <= 3; $i++) {
                $out .= sprintf("\n64 bytes from %s: icmp_seq=%d ttl=56 time=%d.%d ms", $ip, $i, random_int(8, 42), random_int(0, 9));
            }
            $out .= "\n--- $h ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss";
            break;
        case 'ip': case 'ifconfig':
            $out = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n".
                   "    inet 127.0.0.1/8 scope host lo\n".
                   "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n".
                   "    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n".
                   "    (user-mode NAT — ssh reachable on host port ".(22000 + (int)$vm['id']).")";
            break;
        case 'neofetch':
            $out = "      ▄▄▄▄▄▄        root@".$vm['name']."\n".
                   "    ▄████████▄      -----------------\n".
                   "   ▄██████████▄     OS: simOS 1.0 x86_64\n".
                   "   ████████████     Host: QEMU·Farm v".APP_VER."\n".
                   "   ▀██████████▀     Kernel: 6.1.0-farm-amd64\n".
                   "    ▀████████▀      CPU: ".$vm['vcpu']." vCPU\n".
                   "      ▀▀▀▀▀▀        Memory: ".$vm['ram_mb']."MB";
            break;
        case 'history':
            $out = '';
            foreach ($st['history'] as $i => $h) $out .= sprintf("%4d  %s\n", $i + 1, $h);
            $out = rtrim($out);
            break;
        case 'reboot':   return ['reboot' => true, 'out' => ''];
        case 'poweroff': case 'shutdown': return ['poweroff' => true, 'out' => ''];
        case 'exit':
            $out = "logout\n[farm] session closed — the machine keeps running";
            break;
        case 'sudo':
            $out = 'root is not in the sudoers file.  This incident will be reported.';
            break;
        default:
            $out = '-bash: '.$cmd.': command not found';
    }

    if ($redir !== null && $target !== null) {
        $tp = sim_path($cwd, $target);
        $st['files'][$tp] = ($redir === '>>' ? ($st['files'][$tp] ?? '') : '').$out."\n";
        $out = '';
    }
    return ['out' => ($out === '' ? '' : $out."\n").$prompt];
}

function sim_power(array $vm, string $op): array {
    switch ($op) {
        case 'start':
            db()->prepare('UPDATE vms SET state="running", started_at=?, sim_state=? WHERE id=?')
                ->execute([time(), json_encode(sim_seed_state($vm)), $vm['id']]);
            buf_clear($vm);
            buf_append($vm, sim_boot_text($vm));
            return ['state' => 'running'];
        case 'stop': case 'kill':
            db()->prepare('UPDATE vms SET state="stopped", started_at=NULL WHERE id=?')->execute([$vm['id']]);
            buf_append($vm, "\r\n[farm] sim powered off\r\n");
            return ['state' => 'stopped'];
        case 'reset':
            db()->prepare('UPDATE vms SET started_at=?, sim_state=? WHERE id=?')
                ->execute([time(), json_encode(sim_seed_state($vm)), $vm['id']]);
            buf_clear($vm);
            buf_append($vm, "[farm] hard reset\r\n".sim_boot_text($vm));
            return ['state' => 'running'];
    }
    throw new ApiError('bad op');
}

/* ============================== API ======================================= */

function api_dispatch(): void {
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    try {
        $raw  = file_get_contents('php://input');
        $req  = json_decode($raw ?: '', true);
        if (!is_array($req)) $req = $_POST;
        $act  = (string)($req['action'] ?? '');

        $public = ['ping', 'me', 'login', 'register'];
        $csrfed = ['logout','vms','vm_create','vm_power','vm_delete','console','console_clear','stats','events','screen','input'];
        if (!in_array($act, $public, true)) {
            $me = require_auth();
            if (in_array($act, $csrfed, true)) require_csrf($req);
        } else {
            $me = current_user();
        }
        // PHP keeps the session file locked until the request ends: one tab polling the console or
        // the screen would make every other request of the same user wait. Only these change it:
        if (!in_array($act, ['login', 'register', 'logout'], true)) session_write_close();

        switch ($act) {
            case 'ping':
                json_out(['backend' => backend_mode(), 'kvm' => kvm_ok(),
                           'need_setup' => (int)db()->query('SELECT COUNT(*) c FROM users')->fetch()['c'] === 0,
                           'warn_key' => cfg('master_passphrase') === 'CHANGE-ME-please',
                           'version' => APP_VER]);
            case 'me':
                json_out(['user' => $me, 'csrf' => $_SESSION['csrf'] ?? '',
                           'backend' => backend_mode()]);
            case 'register': json_out(act_register($req));
            case 'login':    json_out(act_login($req));
            case 'logout':
                $_SESSION = []; session_destroy();
                json_out(['ok' => true]);
            case 'vms':           json_out(act_vms($me));
            case 'vm_create':     json_out(act_vm_create($req, $me));
            case 'vm_power':      json_out(act_vm_power($req, $me));
            case 'vm_delete':     json_out(act_vm_delete($req, $me));
            case 'console':       json_out(act_console($req, $me));
            case 'console_clear': json_out(act_console_clear($req, $me));
            case 'stats':         json_out(act_stats());
            case 'events':        json_out(act_events($me));
            case 'screen':        json_out(act_screen($req, $me));
            case 'input':         json_out(act_input($req, $me));
            default: throw new ApiError('unknown action');
        }
    } catch (ApiError $e) {
        json_out(['error' => $e->getMessage()]);
    } catch (Throwable $e) {
        error_log($e->getMessage());
        json_out(['error' => 'internal error']);
    }
}

function start_session_for(array $u): void {
    session_regenerate_id(true);
    $_SESSION['uid']  = (int)$u['id'];
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}

function act_register(array $req): array {
    $user = strtolower(trim((string)($req['username'] ?? '')));
    $pass = (string)($req['password'] ?? '');
    if (!preg_match('/^[a-z0-9_-]{3,24}$/', $user)) throw new ApiError('username: 3-24 chars, a-z 0-9 _ -');
    if (strlen($pass) < 8) throw new ApiError('password must be at least 8 characters');
    $count = (int)db()->query('SELECT COUNT(*) c FROM users')->fetch()['c'];
    $algo  = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
    try {
        db()->prepare('INSERT INTO users (username, pass_hash, role, created_at) VALUES (?,?,?,?)')
            ->execute([$user, password_hash($pass, $algo), $count === 0 ? 'admin' : 'user', time()]);
    } catch (PDOException $e) { throw new ApiError('username taken'); }
    $u = ['id' => (int)db()->lastInsertId(), 'username' => $user, 'role' => $count === 0 ? 'admin' : 'user'];
    start_session_for($u);
    log_ev($u['id'], $user, "account created".($count === 0 ? ' (first admin)' : ''));
    return ['ok' => true, 'user' => $u, 'csrf' => $_SESSION['csrf']];
}

function client_ip(): string { return (string)($_SERVER['REMOTE_ADDR'] ?? '?'); }
function login_failures(string $k, int $window): int {
    $st = db()->prepare('SELECT COUNT(*) c FROM login_fail WHERE k = ? AND ts > ?');
    $st->execute([$k, time() - $window]);
    return (int)$st->fetch()['c'];
}
function act_login(array $req): array {
    $user = strtolower(trim((string)($req['username'] ?? '')));
    $pass = (string)($req['password'] ?? '');
    db()->prepare('DELETE FROM login_fail WHERE ts < ?')->execute([time() - 3600]);
    $kUser = client_ip().'|'.$user; $kIp = client_ip();
    // per IP + name (5 / 5 min) and per IP (30 / 15 min); the old counter lived in the session, so a
    // script that simply dropped the cookie could guess passwords without limit
    if (login_failures($kUser, 300) >= 5 || login_failures($kIp, 900) >= 30
        || (($_SESSION['fails'] ?? 0) >= 5 && time() - ($_SESSION['fail_ts'] ?? 0) < 300)) {
        throw new ApiError('too many attempts — wait a few minutes');
    }
    $st = db()->prepare('SELECT * FROM users WHERE username = ?');
    $st->execute([$user]);
    $row = $st->fetch();
    if (!$row || !password_verify($pass, $row['pass_hash'])) {
        $_SESSION['fails'] = ($_SESSION['fails'] ?? 0) + 1;
        $_SESSION['fail_ts'] = time();
        $ins = db()->prepare('INSERT INTO login_fail (k, ts) VALUES (?, ?)');
        $ins->execute([$kUser, time()]); $ins->execute([$kIp, time()]);
        throw new ApiError('invalid credentials');
    }
    unset($_SESSION['fails']);
    start_session_for($row);
    log_ev((int)$row['id'], $row['username'], 'signed in');
    return ['ok' => true, 'user' => ['id' => (int)$row['id'], 'username' => $row['username'], 'role' => $row['role']],
            'csrf' => $_SESSION['csrf']];
}

function act_vms(array $me): array {
    $sql = 'SELECT v.*, u.username AS owner FROM vms v JOIN users u ON u.id = v.user_id';
    if ($me['role'] !== 'admin') $sql .= ' WHERE v.user_id = '.(int)$me['id'];
    $sql .= ' ORDER BY v.id';
    $rows = db()->query($sql)->fetchAll();
    $upd = db()->prepare('UPDATE vms SET state="stopped", pid=NULL, started_at=NULL WHERE id=?');
    foreach ($rows as &$v) {
        if ($v['backend'] === 'qemu' && $v['state'] === 'running' && !pid_alive((int)$v['pid'])) {
            $upd->execute([$v['id']]);
            $v['state'] = 'stopped'; $v['started_at'] = null;
        }
        $v['sshport'] = 22000 + (int)$v['id'];
        $v['iso'] = iso_for($v) !== null;
        $v['cpu'] = ($v['backend'] === 'qemu' && $v['state'] === 'running') ? vm_cpu($v) : null;
    }
    return ['vms' => $rows, 'backend' => backend_mode(), 'kvm' => kvm_ok()];
}

// real CPU use of a VM's qemu process (% of one core) since the last look; the card graph used to be Math.random()
function vm_cpu(array $vm): ?float {
    $pid = (int)$vm['pid'];
    $stat = @file_get_contents("/proc/$pid/stat");
    if ($stat === false) return null;
    $f = explode(' ', substr($stat, strrpos($stat, ')') + 2));
    $ticks = (int)$f[11] + (int)$f[12];               // utime + stime
    $now = microtime(true);
    $file = cfg('data_dir').'/cpu_'.$vm['id'];
    $prev = @json_decode((string)@file_get_contents($file), true);
    @file_put_contents($file, json_encode([$ticks, $now, $pid]));
    if (!is_array($prev) || $prev[2] !== $pid || $now - $prev[1] < 0.5) return null;
    return round(max(0, ($ticks - $prev[0]) / 100 / ($now - $prev[1]) * 100), 1);
}

function act_vm_create(array $req, array $me): array {
    $name = strtolower(trim((string)($req['name'] ?? '')));
    $os   = (string)($req['os'] ?? 'debian-12');
    $vcpu = max(1, min(16, (int)($req['vcpu'] ?? 1)));
    $ram  = max(256, min(16384, (int)($req['ram'] ?? 1024)));
    $disk = max(1, min(200, (int)($req['disk'] ?? 10)));
    if (!preg_match('/^[a-z0-9][a-z0-9_-]{1,24}$/', $name)) throw new ApiError('hostname: 2-25 chars, a-z 0-9 _ -');
    if (!in_array($os, ['debian-12','ubuntu-24.04','alpine-3.20','freebsd-14','tinycore'], true)) throw new ApiError('unknown image');
    $mine = (int)db()->prepare('SELECT COUNT(*) c FROM vms WHERE user_id=?')->execute([(int)$me['id']])
        ? (int)db()->query('SELECT COUNT(*) c FROM vms WHERE user_id='.(int)$me['id'])->fetch()['c'] : 0;
    if ($mine >= cfg('max_vms_per_user')) throw new ApiError('vm quota reached');

    $backend = backend_mode();
    db()->prepare('INSERT INTO vms (user_id,name,os,vcpu,ram_mb,disk_gb,backend,state,created_at) VALUES (?,?,?,?,?,?,?,"stopped",?)')
        ->execute([(int)$me['id'], $name, $os, $vcpu, $ram, $disk, $backend, time()]);
    $id = (int)db()->lastInsertId();
    log_ev((int)$me['id'], $me['username'], "provisioned '{$name}' ({$os}, {$vcpu}vcpu/{$ram}M/{$disk}G, {$backend})");
    return ['ok' => true, 'id' => $id, 'backend' => $backend];
}

function act_vm_power(array $req, array $me): array {
    $vm = own_vm($me, (int)($req['id'] ?? 0));
    $op = (string)($req['op'] ?? '');
    if (!in_array($op, ['start','start_iso','stop','reset','kill'], true)) throw new ApiError('bad op');
    $starting = $op === 'start' || $op === 'start_iso';
    if ($vm['state'] === 'running' && $starting) return ['state' => 'running'];
    if ($vm['state'] === 'stopped' && !$starting) throw new ApiError('machine is off');
    $r = $vm['backend'] === 'qemu' ? qemu_power($vm, $op) : sim_power($vm, $op === 'start_iso' ? 'start' : $op);
    log_ev((int)$me['id'], $me['username'], "'{$vm['name']}' → {$op} ({$vm['backend']})");
    return ['state' => $r['state'], 'output' => buf_read($vm)];
}

function act_vm_delete(array $req, array $me): array {
    $vm = own_vm($me, (int)($req['id'] ?? 0));
    try {
        if ($vm['state'] === 'running') {
            $vm['backend'] === 'qemu' ? qemu_power($vm, 'kill') : sim_power($vm, 'kill');
        }
    } catch (Throwable $e) { /* proceed with removal */ }
    foreach ([disk_path($vm), buf_path($vm), (string)$vm['serial_sock'], (string)$vm['qmp_sock'],
              sock_dir().'/'.$vm['id'].'.pid', cfg('data_dir').'/scr_'.$vm['id'].'.png', cfg('data_dir').'/cpu_'.$vm['id']]
             as $f) { if ($f && file_exists($f)) @unlink($f); }
    db()->prepare('DELETE FROM vms WHERE id=?')->execute([$vm['id']]);
    log_ev((int)$me['id'], $me['username'], "deleted '{$vm['name']}'");
    return ['ok' => true];
}

function act_console(array $req, array $me): array {
    $vm = own_vm($me, (int)($req['id'] ?? 0));
    $hasInput = array_key_exists('input', $req);
    $input = (string)($req['input'] ?? '');

    if ($vm['backend'] === 'sim') {
        if ($hasInput) {
            if ($vm['state'] !== 'running') {
                buf_append($vm, $input."\r\n[farm] no carrier — machine is powered off\r\n");
            } else {
                $st = json_decode((string)$vm['sim_state'], true);
                if (!is_array($st)) $st = sim_seed_state($vm);
                $ret = sim_run($st, $vm, $input);
                if (!empty($ret['clear'])) buf_clear($vm);
                if (!empty($ret['reboot'])) {
                    db()->prepare('UPDATE vms SET started_at=?, sim_state=? WHERE id=?')
                        ->execute([time(), json_encode(sim_seed_state($vm)), $vm['id']]);
                    buf_clear($vm);
                    buf_append($vm, "[farm] hard reset\r\n".sim_boot_text($vm));
                } elseif (!empty($ret['poweroff'])) {
                    db()->prepare('UPDATE vms SET state="stopped", started_at=NULL WHERE id=?')->execute([$vm['id']]);
                    buf_append($vm, "\r\n[farm] sim powered off\r\n");
                    $vm['state'] = 'stopped';
                } else {
                    db()->prepare('UPDATE vms SET sim_state=? WHERE id=?')->execute([json_encode($st), $vm['id']]);
                    buf_append($vm, $input."\r\n".$ret['out']);
                }
            }
        }
    } else {
        db_release();                                     // only files from here on: let other requests in
        if ($vm['state'] === 'running') {
            if ($hasInput && $input !== '') { serial_send((string)$vm['serial_sock'], $input); usleep(150000); }
        } elseif ($hasInput && $input !== '') {
            buf_append($vm, $input."\r\n[farm] no carrier — machine is powered off\r\n");
        }
    }
    return ['output' => buf_read($vm), 'state' => $vm['state'], 'backend' => $vm['backend']];
}

function act_console_clear(array $req, array $me): array {
    $vm = own_vm($me, (int)($req['id'] ?? 0));
    buf_clear($vm);
    return ['ok' => true];
}

function act_stats(): array {
    $all = db()->query('SELECT state, ram_mb, vcpu FROM vms')->fetchAll();
    $run = array_values(array_filter($all, fn($r) => $r['state'] === 'running'));
    $host = ['os' => PHP_OS, 'load' => null, 'mem_kb' => null];
    if (function_exists('sys_get_load_avg')) { $l = sys_get_load_avg(); $host['load'] = round($l[0], 2); }
    if (is_readable('/proc/meminfo')) {
        foreach (file('/proc/meminfo') as $ln) {
            if (str_starts_with($ln, 'MemTotal')) { $host['mem_kb'] = (int)filter_var($ln, FILTER_SANITIZE_NUMBER_INT); break; }
        }
    }
    return [
        'vms' => count($all), 'running' => count($run),
        'ram_alloc' => array_sum(array_column($all, 'ram_mb')), 'ram_live' => array_sum(array_column($run, 'ram_mb')),
        'vcpu_alloc' => array_sum(array_column($all, 'vcpu')), 'vcpu_live' => array_sum(array_column($run, 'vcpu')),
        'backend' => backend_mode(), 'qemu' => qemu_bin() ?: null, 'php' => PHP_VERSION, 'kvm' => kvm_ok(),
        'cipher' => 'AES-256-GCM', 'host' => $host,
    ];
}

/* ---------- screen view: QEMU screenshots + keyboard / mouse through the QMP monitor ---------- */
function act_screen(array $req, array $me): array {
    $vm = own_vm($me, (int)($req['id'] ?? 0));
    db_release();
    if ($vm['backend'] !== 'qemu') throw new ApiError('the screen view needs a real QEMU VM (this one is simulated)');
    if ($vm['state'] !== 'running') return ['state' => 'stopped'];
    $file = cfg('data_dir').'/scr_'.$vm['id'].'.png';
    $fp = qmp_open((string)$vm['qmp_sock']);
    if (!$fp) throw new ApiError('monitor unreachable (VM starting or stopping?)');
    $r = qmp_cmd($fp, ['execute' => 'screendump', 'arguments' => ['filename' => $file, 'format' => 'png']]);
    fclose($fp);
    if (!$r['ok']) throw new ApiError('screenshot failed: '.($r['err'] ?? '?'));
    $png = (string)@file_get_contents($file);
    if ($png === '') throw new ApiError('screenshot failed');
    $hash = substr(sha1($png), 0, 16);
    $size = @getimagesizefromstring($png) ?: [0, 0];
    if (($req['have'] ?? '') === $hash) return ['state' => 'running', 'same' => true, 'hash' => $hash, 'w' => $size[0], 'h' => $size[1]];
    return ['state' => 'running', 'hash' => $hash, 'w' => $size[0], 'h' => $size[1], 'img' => 'data:image/png;base64,'.base64_encode($png)];
}

function act_input(array $req, array $me): array {
    $vm = own_vm($me, (int)($req['id'] ?? 0));
    db_release();
    if ($vm['backend'] !== 'qemu' || $vm['state'] !== 'running') throw new ApiError('machine is not running');
    $events = [];
    $all = (array)($req['events'] ?? []);
    $dropped = max(0, count($all) - 256);                 // a burst of typing; more is refused, and said so
    foreach (array_slice($all, 0, 256) as $e) {
        if (!is_array($e)) continue;
        $t = (string)($e['t'] ?? '');
        if ($t === 'key' && preg_match('/^[a-z0-9_]{1,20}$/', (string)($e['k'] ?? ''))) {
            $events[] = ['type' => 'key', 'data' => ['down' => !empty($e['down']), 'key' => ['type' => 'qcode', 'data' => $e['k']]]];
        } elseif ($t === 'move') {                        // x, y as 0..1 of the screen (usb-tablet = absolute)
            $events[] = ['type' => 'abs', 'data' => ['axis' => 'x', 'value' => (int)round(max(0, min(1, (float)($e['x'] ?? 0))) * 32767)]];
            $events[] = ['type' => 'abs', 'data' => ['axis' => 'y', 'value' => (int)round(max(0, min(1, (float)($e['y'] ?? 0))) * 32767)]];
        } elseif ($t === 'btn' && in_array($e['b'] ?? '', ['left', 'middle', 'right', 'wheel-up', 'wheel-down'], true)) {
            $events[] = ['type' => 'btn', 'data' => ['down' => !empty($e['down']), 'button' => $e['b']]];
        }
    }
    $fp = qmp_open((string)$vm['qmp_sock']);
    if (!$fp) throw new ApiError('monitor unreachable');
    if (!empty($req['cad'])) {
        $r = qmp_cmd($fp, ['execute' => 'send-key', 'arguments' => ['keys' => [
            ['type' => 'qcode', 'data' => 'ctrl'], ['type' => 'qcode', 'data' => 'alt'], ['type' => 'qcode', 'data' => 'delete']]]]);
    } elseif ($events) {
        // The guest's PS/2 keyboard queue is small: a burst of key events sent at once overflows it and
        // the rest of the typing is lost. Feed keys in small groups with a short pause; mouse goes at once.
        $r = ['ok' => true]; $group = []; $keys = 0;
        foreach ($events as $ev) {
            $group[] = $ev;
            if ($ev['type'] === 'key' && ++$keys % 6 === 0) {
                $r = qmp_cmd($fp, ['execute' => 'input-send-event', 'arguments' => ['events' => $group]]);
                $group = [];
                if (!$r['ok']) break;
                usleep(12000);
            }
        }
        if ($r['ok'] && $group) $r = qmp_cmd($fp, ['execute' => 'input-send-event', 'arguments' => ['events' => $group]]);
    } else {
        $r = ['ok' => true];
    }
    fclose($fp);
    if (!$r['ok']) throw new ApiError('input failed: '.($r['err'] ?? '?'));
    return ['ok' => true, 'sent' => count($events), 'dropped' => $dropped];
}

function act_events(array $me): array {
    $sql = 'SELECT msg, ts, username FROM events';
    if ($me['role'] !== 'admin') $sql .= ' WHERE user_id = '.(int)$me['id'];
    $sql .= ' ORDER BY id DESC LIMIT 14';
    return ['events' => db()->query($sql)->fetchAll()];
}

/* ============================ FRONTEND ===================================== */

function render_frontend(): void {
    header('Content-Type: text/html; charset=utf-8');
    header('X-Frame-Options: DENY');
    echo <<<'PAGE'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>QEMU·FARM — single-file hypervisor</title>
<link rel="icon" href='data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="%230e151c"/><rect x="7" y="9" width="18" height="14" rx="2" fill="none" stroke="%2341e08d" stroke-width="2"/><path d="M10 14l3 2-3 2" stroke="%2341e08d" stroke-width="2" fill="none"/><path d="M15 18h6" stroke="%2341e08d" stroke-width="2"/></svg>'>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<style>
:root{
  --bg0:#0a0f14; --bg1:#0e151c; --panel:#111a22; --panel2:#0d141b;
  --line:#1d2b36; --line2:#2a3d4d;
  --ink:#dbe7ee; --dim:#7e93a3; --faint:#49606f;
  --grn:#41e08d; --amb:#f5b455; --red:#ff6161; --cyn:#59c8ff; --vio:#b48cff;
  --disp:'Chakra Petch',sans-serif; --body:'IBM Plex Sans',sans-serif; --mono:'IBM Plex Mono',monospace;
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{background:var(--bg0);color:var(--ink);font-family:var(--body);font-size:14px;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;
  background:
    radial-gradient(1100px 500px at 85% -10%, rgba(89,200,255,.07), transparent 60%),
    radial-gradient(900px 600px at -10% 110%, rgba(65,224,141,.05), transparent 60%),
    repeating-linear-gradient(0deg, transparent 0 39px, rgba(120,150,170,.035) 39px 40px),
    repeating-linear-gradient(90deg, transparent 0 39px, rgba(120,150,170,.035) 39px 40px);}
button,input,select{font:inherit;color:inherit}
h1,h2,h3,.disp{font-family:var(--disp)}
::selection{background:rgba(89,200,255,.25)}
:focus-visible{outline:2px solid var(--cyn);outline-offset:2px}

/* ---------- buttons & chips ---------- */
.btn{font-family:var(--disp);font-weight:600;letter-spacing:.06em;font-size:12px;
  padding:8px 14px;border:1px solid var(--line2);background:linear-gradient(180deg,#16222c,#101a22);
  color:var(--ink);cursor:pointer;border-radius:6px;transition:.18s;text-transform:uppercase}
.btn:hover{transform:translateY(-1px);border-color:var(--cyn);box-shadow:0 4px 18px rgba(0,0,0,.4)}
.btn.grn{border-color:#2b6b4b;color:var(--grn)} .btn.grn:hover{box-shadow:0 4px 18px rgba(65,224,141,.18)}
.btn.cyn{border-color:#2b5a74;color:var(--cyn)} .btn.cyn:hover{box-shadow:0 4px 18px rgba(89,200,255,.18)}
.btn.ghost{background:transparent;border-color:var(--line);color:var(--dim)}
.btn.ghost:hover{color:var(--ink)}
.btn.ghost.danger:hover{color:var(--red);border-color:#6b2b2b}
.btn.big{width:100%;padding:12px;font-size:13px}
.btn.sm{padding:5px 10px;font-size:11px}
.chip{font-family:var(--mono);font-size:10.5px;padding:3px 8px;border:1px solid var(--line2);
  border-radius:4px;color:var(--dim);background:rgba(255,255,255,.02);letter-spacing:.03em}
.chip.os{color:var(--vio);border-color:#3d3358}
.chip.be-sim{color:var(--amb);border-color:#5c4827}
.chip.be-qemu{color:var(--grn);border-color:#2b6b4b}
.led{width:9px;height:9px;border-radius:50%;display:inline-block;flex:none}
.led-run{background:var(--grn);box-shadow:0 0 8px var(--grn);animation:pulse 1.6s infinite}
.led-stop{background:#54401b;box-shadow:0 0 6px rgba(245,180,85,.35);background:var(--amb);opacity:.55}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}

/* ---------- auth ---------- */
.auth{position:relative;z-index:1;min-height:100vh;display:grid;grid-template-columns:minmax(380px,520px) 1fr;gap:0}
.auth-left{padding:6vh 5vw;display:flex;align-items:center;justify-content:center}
.term-card{width:100%;max-width:480px;background:var(--panel2);border:1px solid var(--line);
  border-radius:10px;overflow:hidden;box-shadow:0 30px 80px rgba(0,0,0,.55)}
.term-bar{display:flex;align-items:center;gap:7px;padding:10px 14px;background:#0a1016;border-bottom:1px solid var(--line);
  font-family:var(--mono);font-size:11px;color:var(--faint)}
.dot{width:10px;height:10px;border-radius:50%}.dot.r{background:#ff5f57}.dot.a{background:#febc2e}.dot.g{background:#28c840}
.term-bar span:last-child{margin-left:auto}
.bootlog{font-family:var(--mono);font-size:12px;color:var(--dim);padding:16px 18px 6px;min-height:118px;line-height:1.7;white-space:pre-wrap}
.bootlog .ok{color:var(--grn)} .bootlog .hl{color:var(--cyn)}
.tabs{display:flex;gap:0;padding:0 18px;margin-top:6px}
.tab{flex:1;background:none;border:none;border-bottom:2px solid var(--line);padding:10px;cursor:pointer;
  font-family:var(--disp);font-weight:600;font-size:12px;letter-spacing:.12em;color:var(--faint);transition:.2s}
.tab.on{color:var(--cyn);border-color:var(--cyn)}
#authForm{padding:18px}
#authForm label{display:block;font-family:var(--mono);font-size:11px;color:var(--dim);letter-spacing:.08em;margin-bottom:12px;text-transform:uppercase}
#authForm input{width:100%;margin-top:6px;padding:11px 12px;background:#0a1118;border:1px solid var(--line2);
  border-radius:6px;color:var(--ink);font-family:var(--mono);font-size:13px}
#authForm input:focus{border-color:var(--cyn);outline:none}
.hint{font-family:var(--mono);font-size:11px;color:var(--amb);margin-bottom:12px}
.err{color:var(--red);font-family:var(--mono);font-size:12px;margin-top:12px;min-height:16px}
.auth-right{border-left:1px solid var(--line);padding:8vh 5vw;display:flex;flex-direction:column;justify-content:center;
  background:linear-gradient(160deg, rgba(17,26,34,.5), transparent)}
.brand-lg{font-family:var(--disp);font-weight:700;font-size:clamp(30px,3.4vw,46px);letter-spacing:.04em}
.brand-lg span{color:var(--grn)}
.tag{font-family:var(--mono);font-size:11px;letter-spacing:.35em;color:var(--faint);margin:6px 0 26px}
.auth-right h1{font-size:clamp(24px,2.6vw,38px);line-height:1.25;font-weight:600;max-width:560px}
.auth-right h1 em{font-style:normal;color:var(--cyn)}
.feat{list-style:none;margin:30px 0 26px;display:grid;gap:10px;max-width:560px}
.feat li{font-family:var(--mono);font-size:12.5px;color:var(--dim);padding:10px 14px;border:1px solid var(--line);
  border-left:3px solid var(--line2);border-radius:0 6px 6px 0;background:rgba(255,255,255,.015);transition:.2s}
.feat li:hover{border-left-color:var(--cyn);transform:translateX(4px);color:var(--ink)}
.feat b{color:var(--grn);font-weight:500;margin-right:8px}
.auth-chips{display:flex;gap:10px;flex-wrap:wrap}

/* ---------- header ---------- */
#hdr{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:26px;padding:0 26px;height:58px;
  background:rgba(13,20,27,.92);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.brand{font-family:var(--disp);font-weight:700;font-size:18px;letter-spacing:.05em;white-space:nowrap}
.ver{font-family:var(--mono);font-size:10px;color:var(--faint);margin-left:6px}
.hstats{display:flex;gap:26px;margin:0 auto}
.hs{text-align:center}
.hs span{font-family:var(--disp);font-weight:700;font-size:20px;display:block;line-height:1}
.hs label{font-family:var(--mono);font-size:9.5px;letter-spacing:.18em;color:var(--faint);text-transform:uppercase}
.hs .grn{color:var(--grn)}
.hright{display:flex;align-items:center;gap:14px}
.clock{font-family:var(--mono);font-size:12px;color:var(--dim)}
.userchip{font-family:var(--mono);font-size:12px;color:var(--cyn);border:1px solid var(--line2);padding:5px 10px;border-radius:5px}
.userchip b{color:var(--amb)}
.carrier{position:absolute;left:0;right:0;bottom:-1px;height:1px;overflow:hidden}
.carrier::after{content:"";display:block;height:1px;width:180px;background:linear-gradient(90deg,transparent,var(--grn),transparent);
  animation:scan 5s linear infinite}
@keyframes scan{from{transform:translateX(-200px)}to{transform:translateX(110vw)}}

/* ---------- dashboard ---------- */
#dash{position:relative;z-index:1;max-width:1400px;margin:0 auto;padding:26px}
.toolbar{display:flex;align-items:center;gap:16px;margin-bottom:18px;flex-wrap:wrap}
.toolbar h2{font-size:17px;letter-spacing:.14em;font-weight:700}
.count{font-family:var(--mono);font-size:11px;color:var(--faint);font-weight:400}
.filters{margin-left:auto;display:flex;gap:10px;align-items:center}
.filters select{background:var(--panel2);border:1px solid var(--line2);border-radius:6px;padding:7px 10px;
  font-family:var(--mono);font-size:12px;color:var(--dim)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:18px}
.vm{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:10px;
  padding:16px;position:relative;overflow:hidden;transition:.22s}
.vm::before{content:"";position:absolute;top:0;left:0;right:0;height:2px;background:var(--line2);transition:.25s}
.vm.is-run::before{background:linear-gradient(90deg,var(--grn),transparent 70%)}
.vm:hover{transform:translateY(-3px);border-color:var(--line2);box-shadow:0 16px 40px rgba(0,0,0,.45)}
.vm-top{display:flex;align-items:center;gap:9px;margin-bottom:12px}
.vm-top h3{font-size:16px;letter-spacing:.03em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.vm-top .chip{margin-left:auto}
.vm-top .chip + .chip{margin-left:6px}
.owner{font-family:var(--mono);font-size:10px;color:var(--faint)}
.vm-spec{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:12px}
.vm-spec div{background:rgba(0,0,0,.22);border:1px solid var(--line);border-radius:6px;padding:7px 8px;text-align:center}
.vm-spec dt{font-family:var(--mono);font-size:9px;letter-spacing:.15em;color:var(--faint);text-transform:uppercase}
.vm-spec dd{font-family:var(--disp);font-weight:600;font-size:14px;margin-top:2px}
.spark{width:100%;height:36px;display:block;border:1px dashed var(--line);border-radius:6px;background:rgba(0,0,0,.18)}
.spark.off{display:flex;align-items:center;justify-content:center;font-family:var(--mono);font-size:10px;
  letter-spacing:.3em;color:var(--faint);border-style:solid}
.ssh-hint{font-family:var(--mono);font-size:10.5px;color:var(--faint);margin-top:8px}
.scr{position:fixed;inset:0;z-index:70;background:rgba(3,6,9,.94);display:none;flex-direction:column}
.scr.open{display:flex}
.scr-body{flex:1;display:flex;align-items:center;justify-content:center;overflow:auto;padding:14px}
#scrImg{max-width:100%;max-height:100%;image-rendering:auto;outline:none;border:1px solid var(--line2);cursor:crosshair;background:#000}
#scrImg:focus{border-color:var(--cyn);box-shadow:0 0 0 2px #2be0ff33}
.scr-note{font-family:var(--mono);font-size:11px;color:var(--faint);padding:0 16px 10px}
.ssh-hint b{color:var(--dim);font-weight:400}
.vm-actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.vm-actions .btn{flex:1 1 auto;min-width:56px;padding:8px 6px;font-size:11px}
.vm-actions .btn.danger{flex:0 0 38px}
.empty{grid-column:1/-1;text-align:center;padding:70px 20px;border:1px dashed var(--line);border-radius:10px;
  font-family:var(--mono);color:var(--faint);font-size:13px}
.empty b{color:var(--dim)}

.lower{display:grid;grid-template-columns:1.6fr 1fr;gap:18px;margin-top:26px}
.panel{background:var(--panel2);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.panel-head{font-family:var(--disp);font-weight:600;font-size:12px;letter-spacing:.22em;color:var(--dim);
  padding:12px 16px;border-bottom:1px solid var(--line);background:rgba(0,0,0,.2)}
.evlist{max-height:280px;overflow:auto;padding:8px 0}
.ev{display:flex;gap:12px;padding:7px 16px;font-family:var(--mono);font-size:11.5px;color:var(--dim);border-bottom:1px solid rgba(29,43,54,.5)}
.ev:hover{background:rgba(89,200,255,.04);color:var(--ink)}
.ev-t{color:var(--faint);flex:none}
.ev-u{margin-left:auto;color:var(--vio);flex:none}
.node{padding:14px 16px;display:grid;gap:9px}
.node .nr{display:flex;justify-content:space-between;font-family:var(--mono);font-size:12px;border-bottom:1px dotted var(--line);padding-bottom:7px}
.node .nr b{color:var(--faint);font-weight:400;letter-spacing:.08em}
.node .nr span{color:var(--ink)}
.node .nr span.ok{color:var(--grn)}

/* ---------- console drawer ---------- */
.con{position:fixed;top:0;right:0;bottom:0;width:min(620px,100vw);z-index:60;background:#070c10;
  border-left:1px solid var(--line2);box-shadow:-30px 0 80px rgba(0,0,0,.6);display:flex;flex-direction:column;
  transform:translateX(102%);transition:transform .28s cubic-bezier(.2,.8,.25,1)}
.con.open{transform:translateX(0)}
.con-head{display:flex;align-items:center;gap:12px;padding:13px 16px;border-bottom:1px solid var(--line);background:var(--panel2)}
.con-title b{font-family:var(--disp);font-size:15px;letter-spacing:.04em;display:block}
.con-title span{font-family:var(--mono);font-size:10.5px;color:var(--faint)}
.con-btns{margin-left:auto;display:flex;gap:6px}
.ibtn{background:transparent;border:1px solid var(--line2);border-radius:5px;color:var(--dim);cursor:pointer;
  font-family:var(--mono);font-size:12px;padding:6px 10px;transition:.15s}
.ibtn:hover{color:var(--ink);border-color:var(--cyn)}
.ibtn.warn:hover{color:var(--amb);border-color:var(--amb)}
.ibtn.bad:hover{color:var(--red);border-color:var(--red)}
.term{flex:1;overflow:auto;padding:16px;font-family:var(--mono);font-size:12.5px;line-height:1.55;color:#b8f5cf;
  white-space:pre-wrap;word-break:break-word;position:relative;
  text-shadow:0 0 6px rgba(65,224,141,.18)}
.term::after{content:"";position:absolute;inset:0;pointer-events:none;
  background:repeating-linear-gradient(0deg,rgba(255,255,255,.015) 0 1px,transparent 1px 3px)}
.con-input{display:flex;align-items:center;gap:8px;padding:10px 14px;border-top:1px solid var(--line);background:var(--panel2)}
.con-input .pr{color:var(--grn);font-family:var(--mono)}
.con-input input{flex:1;background:#0a1118;border:1px solid var(--line2);border-radius:6px;padding:9px 12px;
  font-family:var(--mono);font-size:13px;color:var(--ink)}
.con-input input:focus{border-color:var(--grn);outline:none}

/* ---------- modal / toasts ---------- */
/* the hidden attribute loses against any display rule (.ovl/.auth/#hdr set their own), so the login page,
   the header and the "new VPS" dialog could not be hidden: make hidden always win */
[hidden]{display:none!important}
.ovl{position:fixed;inset:0;z-index:70;background:rgba(5,9,13,.75);backdrop-filter:blur(3px);
  display:flex;align-items:center;justify-content:center;animation:fade .2s}
@keyframes fade{from{opacity:0}}
.modal{width:min(460px,92vw);background:var(--panel);border:1px solid var(--line2);border-radius:12px;
  box-shadow:0 40px 100px rgba(0,0,0,.6);animation:pop .25s cubic-bezier(.2,.9,.3,1.2)}
@keyframes pop{from{transform:scale(.94) translateY(10px);opacity:0}}
.modal-head{display:flex;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid var(--line)}
.modal-head h3{font-size:14px;letter-spacing:.2em}
#createForm{padding:20px;display:grid;gap:14px}
#createForm label{font-family:var(--mono);font-size:11px;color:var(--dim);letter-spacing:.08em;text-transform:uppercase;display:block}
#createForm input,#createForm select{width:100%;margin-top:6px;padding:10px 12px;background:#0a1118;
  border:1px solid var(--line2);border-radius:6px;font-family:var(--mono);font-size:13px;color:var(--ink)}
.row3{display:grid;grid-template-columns:1fr 1.3fr 1.3fr;gap:12px}
.modal-note{font-family:var(--mono);font-size:11px;color:var(--faint);border:1px dashed var(--line2);border-radius:6px;padding:9px 12px}
.modal-note b{color:var(--amb)}
#toasts{position:fixed;top:70px;right:22px;z-index:90;display:flex;flex-direction:column;gap:8px}
.toast{font-family:var(--mono);font-size:12px;padding:11px 16px;border-radius:7px;border:1px solid var(--line2);
  background:var(--panel);box-shadow:0 10px 30px rgba(0,0,0,.5);animation:slidein .25s;max-width:340px}
.toast.err{border-color:#6b2b2b;color:var(--red)}
.toast.ok{border-color:#2b6b4b;color:var(--grn)}
@keyframes slidein{from{transform:translateX(30px);opacity:0}}
#bootov{position:fixed;inset:0;z-index:99;background:var(--bg0);display:flex;align-items:center;justify-content:center;
  font-family:var(--mono);color:var(--dim);font-size:13px;letter-spacing:.15em;transition:opacity .5s;pointer-events:none}
@media (max-width:960px){
  .auth{grid-template-columns:1fr}
  .auth-right{border-left:none;border-top:1px solid var(--line);padding:40px 6vw}
  .hstats{display:none}
  .lower{grid-template-columns:1fr}
}
</style>
</head>
<body>

<!-- ══════════ AUTH ══════════ -->
<section id="auth" class="auth" hidden>
  <div class="auth-left">
    <div class="term-card">
      <div class="term-bar"><span class="dot r"></span><span class="dot a"></span><span class="dot g"></span>
        <span>qemu-farm · tty1 · encrypted channel</span></div>
      <pre id="bootlog" class="bootlog"></pre>
      <div class="tabs">
        <button id="tabLogin" class="tab on" type="button">SIGN IN</button>
        <button id="tabReg" class="tab" type="button">CREATE ACCOUNT</button>
      </div>
      <form id="authForm">
        <label>username<input id="aUser" autocomplete="username" required></label>
        <label>password<input id="aPass" type="password" autocomplete="current-password" required></label>
        <p id="regHint" class="hint" hidden>⚠ first account created becomes farm administrator</p>
        <button class="btn cyn big" id="aSubmit" type="submit">AUTHENTICATE ▸</button>
        <p id="aErr" class="err"></p>
      </form>
    </div>
  </div>
  <aside class="auth-right">
    <div class="brand-lg">QEMU<span>·</span>FARM</div>
    <p class="tag">SINGLE-FILE HYPERVISOR PANEL</p>
    <h1>A pocket hypervisor — <em>one PHP file</em>, a whole fleet of virtual machines.</h1>
    <ul class="feat">
      <li><b>[qmp]</b> power control over the QEMU monitor protocol — powerdown · reset · kill</li>
      <li><b>[tty]</b> serial console bridged through PHP straight into your browser</li>
      <li><b>[db]</b> SQLite vault sealed with AES-256-GCM, decrypted only in-flight</li>
      <li><b>[acl]</b> multi-user tenants + admin role, argon2id credentials</li>
    </ul>
    <div class="auth-chips">
      <span class="chip" id="chipBackend">backend: probing…</span>
      <span class="chip" id="chipSetup">store: …</span>
      <span class="chip" id="chipKey">vault key: …</span>
    </div>
  </aside>
</section>

<!-- ══════════ APP ══════════ -->
<header id="hdr" hidden>
  <div class="brand">▣ QEMU·FARM<span class="ver">v1.0</span></div>
  <div class="hstats">
    <div class="hs"><span id="sVms">0</span><label>vms</label></div>
    <div class="hs"><span id="sRun" class="grn">0</span><label>running</label></div>
    <div class="hs"><span id="sCpu">0</span><label>vcpu live</label></div>
    <div class="hs"><span id="sRam">0</span><label>ram live</label></div>
  </div>
  <div class="hright">
    <span id="clock" class="clock"></span>
    <span class="userchip" id="userChip">—</span>
    <button id="btnOut" class="btn ghost sm">logout</button>
  </div>
  <div class="carrier"></div>
</header>

<main id="dash" hidden>
  <section class="toolbar">
    <h2 class="disp">VIRTUAL MACHINES <span class="count" id="vmCount"></span></h2>
    <div class="filters">
      <select id="fState"><option value="">state: all</option><option value="running">running</option><option value="stopped">stopped</option></select>
      <select id="fOwner" hidden><option value="">owner: all</option></select>
      <button id="btnNew" class="btn cyn">+ NEW VPS</button>
    </div>
  </section>
  <section id="grid" class="grid"></section>
  <section class="lower">
    <div class="panel">
      <div class="panel-head">FARM LOG</div>
      <div id="evList" class="evlist"></div>
    </div>
    <div class="panel">
      <div class="panel-head">NODE</div>
      <div id="nodeInfo" class="node"></div>
    </div>
  </section>
</main>

<!-- ══════════ CONSOLE ══════════ -->
<div id="con" class="con" aria-hidden="true">
  <div class="con-head">
    <span class="led led-stop" id="conLed"></span>
    <div class="con-title"><b id="conName">—</b><span id="conSub">serial · ttyS0</span></div>
    <div class="con-btns">
      <button id="conReboot" class="ibtn warn" title="reboot">⟳</button>
      <button id="conOff" class="ibtn bad" title="power off">⏻</button>
      <button id="conClear" class="ibtn" title="clear screen">⌫</button>
      <button id="conClose" class="ibtn" title="close">✕</button>
    </div>
  </div>
  <pre id="termBody" class="term"></pre>
  <div class="con-input">
    <span class="pr">›</span>
    <input id="conIn" autocomplete="off" spellcheck="false" placeholder="type… Enter sends">
    <button id="conCc" class="ibtn" title="send Ctrl+C">^C</button>
  </div>
</div>

<!-- ══════════ SCREEN ══════════ -->
<div id="scr" class="scr" aria-hidden="true">
  <div class="con-head">
    <span class="led led-stop" id="scrLed"></span>
    <div class="con-title"><b id="scrName">—</b><span id="scrSub">screen</span></div>
    <div class="con-btns">
      <button id="scrCad" class="ibtn warn" title="send Ctrl+Alt+Del">ctrl-alt-del</button>
      <button id="scrCon" class="ibtn" title="serial console">console</button>
      <button id="scrClose" class="ibtn" title="close (Esc twice)">✕</button>
    </div>
  </div>
  <div class="scr-body"><img id="scrImg" tabindex="0" alt="VM screen" draggable="false"></div>
  <div class="scr-note" id="scrNote">click the screen to type into the VM · Esc twice closes</div>
</div>

<!-- ══════════ CREATE MODAL ══════════ -->
<div id="ovl" class="ovl" hidden>
  <div class="modal">
    <div class="modal-head"><h3 class="disp">PROVISION NEW VPS</h3><button id="mClose" class="ibtn">✕</button></div>
    <form id="createForm">
      <label>hostname<input id="mName" placeholder="web-01" required pattern="[a-z0-9][a-z0-9_-]{1,24}"></label>
      <label>image
        <select id="mOs">
          <option value="debian-12">debian-12</option>
          <option value="ubuntu-24.04">ubuntu-24.04</option>
          <option value="alpine-3.20">alpine-3.20</option>
          <option value="freebsd-14">freebsd-14</option>
          <option value="tinycore">tinycore</option>
        </select>
      </label>
      <div class="row3">
        <label>vcpu<input id="mVcpu" type="number" min="1" max="16" value="1"></label>
        <label>ram MB<input id="mRam" type="number" min="256" max="16384" step="256" value="1024"></label>
        <label>disk GB<input id="mDisk" type="number" min="1" max="200" value="10"></label>
      </div>
      <div class="modal-note" id="mNote">backend: …</div>
      <button class="btn grn big" type="submit">▸ PROVISION MACHINE</button>
    </form>
  </div>
</div>

<div id="toasts"></div>

<script>
'use strict';
const $=id=>document.getElementById(id);
const S={me:null,csrf:'',backend:'?',vms:[],series:{},con:null,conTimer:null,mode:'login'};

async function api(action,data={}){
  const r=await fetch('',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(Object.assign({action,csrf:S.csrf},data))});
  let j; try{j=await r.json()}catch(e){throw new Error('bad response')}
  if(j.error) throw new Error(j.error);
  return j;
}
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const strip=s=>s.replace(/\r/g,'').replace(/\u001b\[[0-9;?]*[A-Za-z]/g,'');
function toast(msg,kind='ok'){
  const t=document.createElement('div');t.className='toast '+kind;t.textContent=msg;
  $('toasts').appendChild(t);setTimeout(()=>{t.style.opacity='0';t.style.transition='.4s';setTimeout(()=>t.remove(),400)},3800);
}
function fmtUp(sec){
  sec=Math.max(0,sec|0);
  const h=(sec/3600)|0,m=((sec%3600)/60)|0,s=sec%60;
  return h>0?h+'h '+String(m).padStart(2,'0')+'m':m>0?m+'m '+String(s).padStart(2,'0')+'s':s+'s';
}

/* ---------- boot ---------- */
async function boot(){
  let ping={backend:'sim',need_setup:false,warn_key:false};
  try{ping=await api('ping')}catch(e){}
  S.backend=ping.backend;
  if(ping.backend==='sim'){
    $('chipBackend').textContent='backend: SIMULATION (qemu not found)';
  }else{
    $('chipBackend').textContent=ping.kvm?'backend: QEMU + KVM':'backend: QEMU (no KVM: emulation, slow)';
  }
  $('chipSetup').textContent=ping.need_setup?'store: empty — first signup = admin':'store: vault sealed ✓';
  $('chipKey').textContent=ping.warn_key?'⚠ vault key: default passphrase!':'vault key: custom ✓';
  try{
    const me=await api('me');
    if(me.user){S.me=me.user;S.csrf=me.csrf;enterDash();return;}
  }catch(e){}
  showAuth(ping);
}
function typeBoot(ping){
  const lines=[
    'qemu-farm v1.0 — single-node control plane',
    '> loading encrypted store ......... <span class="ok">ok</span> (aes-256-gcm)',
    '> probing hypervisor .............. <span class="hl">'+(ping.backend==='qemu'?'qemu-system-x86_64 + kvm':'simulation core')+'</span>',
    '> serial bridge ................... <span class="ok">ready</span>',
    '> awaiting credentials _'
  ];
  const el=$('bootlog');el.innerHTML='';let i=0;
  const step=()=>{ if(i<lines.length){el.innerHTML+=lines[i++]+'\n';setTimeout(step,i===lines.length?0:180);} };
  step();
}
function showAuth(ping){
  $('auth').hidden=false;$('hdr').hidden=true;$('dash').hidden=true;
  typeBoot(ping);
}

/* ---------- auth ---------- */
$('tabLogin').onclick=()=>{S.mode='login';$('tabLogin').classList.add('on');$('tabReg').classList.remove('on');$('regHint').hidden=true;$('aSubmit').textContent='AUTHENTICATE ▸';};
$('tabReg').onclick =()=>{S.mode='register';$('tabReg').classList.add('on');$('tabLogin').classList.remove('on');$('regHint').hidden=false;$('aSubmit').textContent='CREATE ACCOUNT ▸';};
$('authForm').onsubmit=async e=>{
  e.preventDefault();$('aErr').textContent='';
  try{
    const j=await api(S.mode,{username:$('aUser').value,password:$('aPass').value});
    S.me=j.user;S.csrf=j.csrf;enterDash();
  }catch(err){$('aErr').textContent='✗ '+err.message;}
};
$('btnOut').onclick=async()=>{try{await api('logout')}catch(e){} location.reload();};

/* ---------- dashboard ---------- */
function enterDash(){
  $('auth').hidden=true;$('hdr').hidden=false;$('dash').hidden=false;
  $('userChip').innerHTML=esc(S.me.username)+(S.me.role==='admin'?' <b>· admin</b>':'');
  if(S.me.role==='admin'){
    $('fOwner').hidden=false;
  }
  const ov=document.createElement('div');ov.id='bootov';ov.textContent='▸ attaching to farm…';
  document.body.appendChild(ov);
  setTimeout(()=>{ov.style.opacity='0';setTimeout(()=>ov.remove(),500)},650);
  pollAll();setInterval(pollAll,3000);
  setInterval(()=>{ $('clock').textContent=new Date().toISOString().slice(0,19).replace('T',' · ')+' UTC'; },1000);
}
async function pollAll(){
  try{
    const [v,s,ev]=await Promise.all([api('vms'),api('stats'),api('events')]);
    S.vms=v.vms;renderGrid();renderStats(s);renderNode(s);renderEvents(ev.events);
  }catch(e){ if(/auth/i.test(e.message)) location.reload(); }
}
function renderStats(s){
  $('sVms').textContent=s.vms;$('sRun').textContent=s.running;
  $('sCpu').textContent=s.vcpu_live+'/'+s.vcpu_alloc;
  $('sRam').textContent=(s.ram_live/1024).toFixed(1)+'G';
}
function renderNode(s){
  const h=s.host;
  $('nodeInfo').innerHTML=[
    ['backend', s.backend==='qemu'?(s.kvm?'qemu + kvm':'qemu, emulation (no /dev/kvm access)'):'simulation'],
    ['qemu binary', s.qemu||'— not found —'],
    ['php', s.php],
    ['vault', s.cipher+' <span class="ok">✓ sealed</span>'],
    ['host load', h.load??'n/a'],
    ['host memory', h.mem_kb?(h.mem_kb/1024/1024).toFixed(1)+' GiB':'n/a'],
  ].map(r=>'<div class="nr"><b>'+esc(r[0])+'</b><span>'+r[1]+'</span></div>').join('');
}
function renderEvents(list){
  $('evList').innerHTML=list.length?list.map(e=>
    '<div class="ev"><span class="ev-t">'+new Date(e.ts*1000).toLocaleTimeString()+'</span>'+
    '<span>'+esc(e.msg)+'</span><span class="ev-u">@'+esc(e.username||'?')+'</span></div>').join('')
    :'<div class="ev"><span>no events yet — provision a machine</span></div>';
}
function vmCard(v){
  const run=v.state==='running';
  const up=run&&v.started_at?fmtUp(Date.now()/1000-v.started_at):'—';
  return '<article class="vm'+(run?' is-run':'')+'" data-id="'+v.id+'">'+
    '<div class="vm-top"><span class="led '+(run?'led-run':'led-stop')+'"></span>'+
    '<h3>'+esc(v.name)+'</h3><span class="owner">@'+esc(v.owner)+'</span>'+
    '<span class="chip os">'+esc(v.os)+'</span>'+
    '<span class="chip be-'+esc(v.backend)+'">'+esc(v.backend)+'</span></div>'+
    '<dl class="vm-spec">'+
    '<div><dt>vcpu</dt><dd>'+v.vcpu+'</dd></div>'+
    '<div><dt>ram</dt><dd>'+v.ram_mb+'M</dd></div>'+
    '<div><dt>disk</dt><dd>'+v.disk_gb+'G</dd></div>'+
    '<div><dt>up</dt><dd>'+up+'</dd></div></dl>'+
    (run?'<canvas class="spark" width="280" height="36"></canvas>'
        :'<div class="spark off">— NO SIGNAL —</div>')+
    (v.backend==='qemu'&&run?'<div class="ssh-hint">ssh <b>-p '+v.sshport+' root@localhost</b></div>':'')+
    '<div class="vm-actions">'+
    (run
      ?'<button data-act="console" class="btn cyn">console</button>'+
       (v.backend==='qemu'?'<button data-act="screen" class="btn cyn">screen</button>':'')+
       '<button data-act="stop" class="btn">stop</button>'+
       '<button data-act="reset" class="btn ghost">reboot</button>'
      :'<button data-act="start" class="btn grn">start</button>'+
       (v.backend==='qemu'&&v.iso?'<button data-act="start_iso" class="btn ghost" title="boot the installer / rescue CD once">start from ISO</button>':'')+
       '<button data-act="console" class="btn ghost">console</button>')+
    '<button data-act="del" class="btn ghost danger" title="delete">✕</button>'+
    '</div></article>';
}
function renderGrid(){
  const fs=$('fState').value,fo=$('fOwner').value;
  let list=S.vms.filter(v=>(!fs||v.state===fs)&&(!fo||v.owner===fo));
  $('vmCount').textContent='['+list.length+'/'+S.vms.length+']';
  const owners=[...new Set(S.vms.map(v=>v.owner))];
  const sel=$('fOwner');const cur=sel.value;
  sel.innerHTML='<option value="">owner: all</option>'+owners.map(o=>'<option>'+esc(o)+'</option>').join('');
  sel.value=cur;
  const grid=$('grid');
  grid.innerHTML=list.length?list.map(vmCard).join('')
    :'<div class="empty">no machines match.<br><b>hit “+ NEW VPS” to provision your first node.</b></div>';
  list.filter(v=>v.state==='running').forEach(v=>{
    const cv=grid.querySelector('.vm[data-id="'+v.id+'"] canvas');
    if(!cv) return;
    const s=S.series[v.id]||(S.series[v.id]=[]);
    if(v.backend==='qemu'){ if(v.cpu!=null) s.push(Math.min(100,v.cpu)); }   // real CPU % of the VM
    else { const last=s.length?s[s.length-1]:40; s.push(Math.min(96,Math.max(6,last+(Math.random()*26-13)))); }  // sim: simulated
    if(s.length>30)s.shift();
    drawSpark(cv,s,'#41e08d');
    if(v.backend==='qemu'&&v.cpu!=null) cv.title='CPU '+v.cpu+'% of one core';
  });
}
function drawSpark(cv,ser,color){
  const ctx=cv.getContext('2d'),w=cv.width,h=cv.height;
  ctx.clearRect(0,0,w,h);
  if(ser.length<2)return;
  ctx.beginPath();
  ser.forEach((v,i)=>{const x=1+i/(ser.length-1)*(w-2),y=h-3-(v/100)*(h-8);i?ctx.lineTo(x,y):ctx.moveTo(x,y);});
  ctx.strokeStyle=color;ctx.lineWidth=1.5;ctx.stroke();
  ctx.lineTo(w-1,h-1);ctx.lineTo(1,h-1);ctx.closePath();
  ctx.fillStyle=color+'22';ctx.fill();
}
$('fState').onchange=renderGrid;$('fOwner').onchange=renderGrid;

$('grid').addEventListener('click',async e=>{
  const b=e.target.closest('[data-act]');if(!b)return;
  const id=+e.target.closest('.vm').dataset.id,act=b.dataset.act;
  try{
    if(act==='console'){openConsole(id);return;}
    if(act==='screen'){openScreen(id);return;}
    if(act==='del'){ if(!confirm('Destroy VM #'+id+' and its disk?'))return;
      await api('vm_delete',{id});toast('machine destroyed','ok');pollAll();return;}
    if(act==='start'||act==='start_iso'||act==='stop'||act==='reset'){
      b.disabled=true;const j=await api('vm_power',{id,op:act});
      toast('VM #'+id+' → '+act+' · '+j.state, j.state==='running'?'ok':'err');pollAll();return;}
  }catch(err){toast(err.message,'err');b.disabled=false;}
});

/* ---------- create ---------- */
$('btnNew').onclick=()=>{$('ovl').hidden=false;
  $('mNote').innerHTML='will be provisioned on: <b>'+esc(S.backend)+'</b>'+(S.backend==='sim'?' (qemu binary not found — shell is emulated)':' (expects an ISO in ./isos/&lt;image&gt;.iso)');
  $('mName').focus();};
$('mClose').onclick=()=>$('ovl').hidden=true;
$('ovl').addEventListener('click',e=>{if(e.target===$('ovl'))$('ovl').hidden=true;});
$('createForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    await api('vm_create',{name:$('mName').value,os:$('mOs').value,
      vcpu:+$('mVcpu').value,ram:+$('mRam').value,disk:+$('mDisk').value});
    $('ovl').hidden=true;$('createForm').reset();toast('VPS provisioned ✓','ok');pollAll();
  }catch(err){toast(err.message,'err');}
};

/* ---------- console ---------- */
function openConsole(id){
  const vm=S.vms.find(v=>v.id===id);if(!vm)return;
  S.con={id,name:vm.name};
  $('conName').textContent=vm.name;
  $('conSub').textContent=(vm.backend==='qemu'?'serial · ttyS0':'simulated shell')+' · '+vm.os;
  $('con').classList.add('open');$('con').setAttribute('aria-hidden','false');
  $('termBody').textContent='';$('conIn').value='';$('conIn').focus();
  conPoll();
  clearInterval(S.conTimer);S.conTimer=setInterval(conPoll,700);
}
function closeConsole(){
  S.con=null;clearInterval(S.conTimer);
  $('con').classList.remove('open');$('con').setAttribute('aria-hidden','true');
}
async function conPoll(){
  if(!S.con)return;
  try{
    const j=await api('console',{id:S.con.id});
    const el=$('termBody');
    const pin=el.scrollTop+el.clientHeight>=el.scrollHeight-40;
    const txt=strip(j.output);
    if(el.textContent!==txt){el.textContent=txt;if(pin)el.scrollTop=el.scrollHeight;}
    const led=$('conLed');led.className='led '+(j.state==='running'?'led-run':'led-stop');
  }catch(e){}
}
$('conIn').addEventListener('keydown',async e=>{
  if(e.key!=='Enter')return;
  e.preventDefault();
  const v=e.target.value;e.target.value='';
  if(!S.con)return;
  try{await api('console',{id:S.con.id,input:v+'\r'});conPoll();}catch(err){toast(err.message,'err');}
});
$('conCc').onclick=async()=>{if(S.con){try{await api('console',{id:S.con.id,input:'\u0003'});conPoll();}catch(e){}}};
$('conClear').onclick=async()=>{if(S.con){try{await api('console_clear',{id:S.con.id});$('termBody').textContent='';}catch(e){}}};
$('conReboot').onclick=async()=>{if(!S.con)return;try{await api('vm_power',{id:S.con.id,op:'reset'});toast('reboot issued','ok');}catch(e){toast(e.message,'err')}};
$('conOff').onclick=async()=>{if(!S.con)return;try{await api('vm_power',{id:S.con.id,op:'stop'});toast('powered off','err');pollAll();}catch(e){toast(e.message,'err')}};
$('conClose').onclick=closeConsole;
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!S.scr){$('ovl').hidden=true;closeConsole();}});

/* ---------- screen view ---------- */
const QK={Enter:'ret',Escape:'esc',Backspace:'backspace',Tab:'tab',Space:'spc',Minus:'minus',Equal:'equal',
  BracketLeft:'bracket_left',BracketRight:'bracket_right',Backslash:'backslash',Semicolon:'semicolon',Quote:'apostrophe',
  Backquote:'grave_accent',Comma:'comma',Period:'dot',Slash:'slash',CapsLock:'caps_lock',ShiftLeft:'shift',ShiftRight:'shift_r',
  ControlLeft:'ctrl',ControlRight:'ctrl_r',AltLeft:'alt',AltRight:'alt_r',MetaLeft:'meta_l',MetaRight:'meta_r',
  ArrowUp:'up',ArrowDown:'down',ArrowLeft:'left',ArrowRight:'right',Insert:'insert',Delete:'delete',Home:'home',End:'end',
  PageUp:'pgup',PageDown:'pgdn',NumLock:'num_lock',NumpadAdd:'kp_add',NumpadSubtract:'kp_subtract',NumpadMultiply:'kp_multiply',
  NumpadDivide:'kp_divide',NumpadEnter:'kp_enter',NumpadDecimal:'kp_decimal',PrintScreen:'print',ScrollLock:'scroll_lock',
  Pause:'pause',ContextMenu:'menu',IntlBackslash:'less'};
function qcode(code){
  if(/^Key[A-Z]$/.test(code))return code.slice(3).toLowerCase();
  if(/^Digit[0-9]$/.test(code))return code.slice(5);
  if(/^F([1-9]|1[0-2])$/.test(code))return code.toLowerCase();
  if(/^Numpad[0-9]$/.test(code))return 'kp_'+code.slice(6);
  return QK[code]||null;
}
function openScreen(id){
  const vm=S.vms.find(v=>v.id===id);if(!vm)return;
  S.scr={id,name:vm.name,hash:'',busy:false,q:[],frames:0,t0:Date.now(),lastEsc:0,down:new Set()};
  $('scrName').textContent=vm.name;$('scrSub').textContent='screen · '+vm.os;
  $('scrImg').removeAttribute('src');
  $('scr').classList.add('open');$('scr').setAttribute('aria-hidden','false');
  $('scrImg').focus();
  scrLoop(S.scr);
}
function closeScreen(){
  if(!S.scr)return;
  const sc=S.scr;
  sc.down.forEach(k=>sc.q.push({t:'key',k,down:false}));   // release held keys in the VM
  scrFlush(sc);
  S.scr=null;$('scr').classList.remove('open');$('scr').setAttribute('aria-hidden','true');
}
async function scrLoop(sc){
  while(S.scr===sc){
    const t=Date.now();let same=true;
    try{
      const j=await api('screen',{id:sc.id,have:sc.hash});
      if(S.scr!==sc)return;
      $('scrLed').className='led '+(j.state==='running'?'led-run':'led-stop');
      if(j.state!=='running'){$('scrNote').textContent='machine is off';await new Promise(r=>setTimeout(r,1500));continue;}
      if(j.img){$('scrImg').src=j.img;sc.hash=j.hash;same=false;sc.frames++;}
      sc.w=j.w;sc.h=j.h;
      const secs=(Date.now()-sc.t0)/1000;
      $('scrNote').textContent=(j.w||'?')+'×'+(j.h||'?')+' · '+(sc.frames/Math.max(1,secs)).toFixed(1)+' new frames/s · '+
        (Date.now()-t)+' ms per update · click to type, Esc twice closes';
    }catch(e){ if(S.scr!==sc)return; $('scrNote').textContent='screen: '+e.message; await new Promise(r=>setTimeout(r,1500)); }
    await new Promise(r=>setTimeout(r,same?250:120));      // faster while the picture changes
  }
}
async function scrFlush(sc){
  if(sc.busy||!sc.q.length)return;
  sc.busy=true;
  const events=sc.q.splice(0,64);
  try{await api('input',{id:sc.id,events});}catch(e){$('scrNote').textContent='input: '+e.message;}
  sc.busy=false;
  if(sc.q.length)scrFlush(sc);
}
function scrKey(e,down){
  const sc=S.scr;if(!sc||document.activeElement!==$('scrImg'))return;
  if(down&&e.key==='Escape'){ if(Date.now()-sc.lastEsc<600){closeScreen();e.preventDefault();return;} sc.lastEsc=Date.now(); }
  const k=qcode(e.code);if(!k)return;
  e.preventDefault();e.stopPropagation();
  if(down&&e.repeat&&sc.down.has(k)){sc.q.push({t:'key',k,down:true});scrFlush(sc);return;}
  // the browser says Shift is on but no Shift key went down here (on-screen keyboards, Shift held while
  // clicking into the screen): press Shift around this key so capitals and symbols still come out right
  const mods=['shift','shift_r','ctrl','ctrl_r','alt','alt_r'];
  if(down&&e.shiftKey&&!mods.includes(k)&&!sc.down.has('shift')&&!sc.down.has('shift_r')){
    sc.q.push({t:'key',k:'shift',down:true});(sc.synth||(sc.synth=new Set())).add(k);
  }
  if(down)sc.down.add(k);else sc.down.delete(k);
  sc.q.push({t:'key',k,down});
  if(!down&&sc.synth&&sc.synth.delete(k))sc.q.push({t:'key',k:'shift',down:false});
  scrFlush(sc);
}
document.addEventListener('keydown',e=>scrKey(e,true),true);
document.addEventListener('keyup',e=>scrKey(e,false),true);
function scrPos(e){const r=$('scrImg').getBoundingClientRect();return {x:(e.clientX-r.left)/r.width,y:(e.clientY-r.top)/r.height};}
let lastMove=0;
$('scrImg').addEventListener('mousemove',e=>{
  const sc=S.scr;if(!sc)return;const now=Date.now();if(now-lastMove<40)return;lastMove=now;
  const p=scrPos(e);sc.q=sc.q.filter(x=>x.t!=='move');sc.q.push({t:'move',x:p.x,y:p.y});scrFlush(sc);
});
const BTN=['left','middle','right'];
$('scrImg').addEventListener('mousedown',e=>{const sc=S.scr;if(!sc)return;$('scrImg').focus();e.preventDefault();
  const p=scrPos(e);sc.q.push({t:'move',x:p.x,y:p.y},{t:'btn',b:BTN[e.button]||'left',down:true});scrFlush(sc);});
$('scrImg').addEventListener('mouseup',e=>{const sc=S.scr;if(!sc)return;e.preventDefault();
  sc.q.push({t:'btn',b:BTN[e.button]||'left',down:false});scrFlush(sc);});
$('scrImg').addEventListener('wheel',e=>{const sc=S.scr;if(!sc)return;e.preventDefault();
  const b=e.deltaY<0?'wheel-up':'wheel-down';sc.q.push({t:'btn',b,down:true},{t:'btn',b,down:false});scrFlush(sc);},{passive:false});
$('scrImg').addEventListener('contextmenu',e=>e.preventDefault());
$('scrCad').onclick=async()=>{if(!S.scr)return;try{await api('input',{id:S.scr.id,cad:1});toast('Ctrl+Alt+Del sent','ok');}catch(e){toast(e.message,'err')}};
$('scrCon').onclick=()=>{const id=S.scr&&S.scr.id;closeScreen();if(id)openConsole(id);};
$('scrClose').onclick=closeScreen;

boot();
</script>
</body>
</html>
PAGE;
}