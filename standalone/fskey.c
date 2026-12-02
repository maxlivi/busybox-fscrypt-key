/*
 * fskey - emergency tool for fscrypt (v2 policy) directories, compatible
 * with the busybox applet fscrypt_key (same commands, same key file).
 * Static musl binary, no busybox needed.
 *
 * Copyright (C) 2026 Massimo Bollati. GPLv2.
 * yescrypt: openwall/yescrypt (Colin Percival, Alexander Peslyak), BSD.
 *
 * Key file (default DIR.fskey), one text line:
 *   fskey1 $y$<params>$<salt> <128 hex: master key XOR SHA-512(yescrypt string)>
 * The kernel returns the key identifier when the key is added: if it is
 * not the one in the directory policy, the passphrase is wrong.
 *
 * Usage:  fskey init|unlock|lock|passwd|status DIR [KEYFILE]
 * Passphrase from $FSCRYPT_PASSPHRASE (new one for passwd: $FSCRYPT_NEWPASS),
 * prompted without echo if stdin is a terminal, else one line from stdin.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <linux/fscrypt.h>
#include "yescrypt/yescrypt.h"
#include "sha512.h"

#define KEY_SIZE  64
#define ID_SIZE   FSCRYPT_KEY_IDENTIFIER_SIZE
#define MAGIC     "fskey1"
#define VERSION   "fskey 1.0 (2026-12-02)"

static uint8_t master[KEY_SIZE];

static void wipe(void *p, size_t n)
{
	volatile uint8_t *v = p;
	while (n--)
		*v++ = 0;
}

static void die(const char *fmt, ...)
{
	va_list ap;
	fputs("fskey: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	wipe(master, KEY_SIZE);
	exit(1);
}

static void die_errno(const char *what)
{
	die("%s: %s", what, strerror(errno));
}

static void usage(void)
{
	fputs(VERSION "\n"
	      "usage: fskey init|unlock|lock|passwd|status DIR [KEYFILE]\n"
	      "  init    encrypt empty DIR with a new random key\n"
	      "  unlock  add the key to the kernel\n"
	      "  lock    remove the key (all users)\n"
	      "  passwd  change passphrase (rewrites KEYFILE only)\n"
	      "  status  show whether DIR is unlocked\n"
	      "KEYFILE defaults to DIR.fskey (same format as busybox fscrypt_key).\n"
	      "Passphrase from $FSCRYPT_PASSPHRASE (new: $FSCRYPT_NEWPASS),\n"
	      "prompted if interactive, else read from stdin.\n", stderr);
	exit(1);
}

/* ---- passphrase input ------------------------------------------------ */

static char *read_line(FILE *f)
{
	char *s = NULL;
	size_t cap = 0;
	ssize_t n = getline(&s, &cap, f);

	if (n < 0) {
		free(s);
		return NULL;
	}
	if (n > 0 && s[n - 1] == '\n')
		s[--n] = '\0';
	return s;
}

static char *get_pass(const char *env, const char *prompt)
{
	char *s = getenv(env);

	if (s) {
		s = strdup(s);
	} else if (isatty(STDIN_FILENO)) {
		struct termios old, noecho;

		fputs(prompt, stderr);
		fflush(stderr);
		if (tcgetattr(STDIN_FILENO, &old) != 0)
			die_errno("tcgetattr");
		noecho = old;
		noecho.c_lflag &= ~ECHO;
		noecho.c_lflag |= ECHONL;
		tcsetattr(STDIN_FILENO, TCSAFLUSH, &noecho);
		s = read_line(stdin);
		tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
	} else {
		s = read_line(stdin);
	}
	if (!s)
		die("no passphrase");
	if (!s[0])
		die("empty passphrase");
	return s;
}

static void free_pass(char *s)
{
	if (s) {
		wipe(s, strlen(s));
		free(s);
	}
}

static char *get_new_pass(const char *env)
{
	char *s = get_pass(env, "New passphrase: ");

	if (!getenv(env) && isatty(STDIN_FILENO)) {
		char *s2 = get_pass(env, "Repeat: ");
		if (strcmp(s, s2) != 0)
			die("passphrases differ");
		free_pass(s2);
	}
	return s;
}

/* ---- key masking: SHA-512(yescrypt(pass, setting)) ------------------- */

static void make_mask(const char *pass, const char *setting, uint8_t mask[KEY_SIZE])
{
	uint8_t *h = yescrypt((const uint8_t *)pass, (const uint8_t *)setting);

	if (!h)
		die("yescrypt failed (bad setting or out of memory)");
	sha512(h, strlen((char *)h), mask);
	wipe(h, strlen((char *)h));
}

static void xor_key(uint8_t *dst, const uint8_t *a, const uint8_t *b)
{
	for (int i = 0; i < KEY_SIZE; i++)
		dst[i] = a[i] ^ b[i];
}

/* ---- key file ------------------------------------------------------- */

static int unhex(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static void read_keyfile(const char *kf, char *setting, uint8_t wrapped[KEY_SIZE])
{
	char buf[512], magic[8], hex[2 * KEY_SIZE + 2];
	int fd = open(kf, O_RDONLY);
	ssize_t n;

	if (fd < 0)
		die_errno(kf);
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n < 0)
		die_errno(kf);
	buf[n] = '\0';
	if (sscanf(buf, "%7s %63s %129s", magic, setting, hex) != 3
	 || strcmp(magic, MAGIC) != 0
	 || strncmp(setting, "$y$", 3) != 0
	 || strlen(hex) != 2 * KEY_SIZE)
		die("%s: bad key file", kf);
	for (int i = 0; i < KEY_SIZE; i++) {
		int hi = unhex(hex[2 * i]), lo = unhex(hex[2 * i + 1]);
		if (hi < 0 || lo < 0)
			die("%s: bad key file", kf);
		wrapped[i] = hi << 4 | lo;
	}
}

static void read_random(void *buf, size_t n)
{
	int fd = open("/dev/urandom", O_RDONLY);

	if (fd < 0 || read(fd, buf, n) != (ssize_t)n)
		die_errno("/dev/urandom");
	close(fd);
}

/* New setting "$y$jDT$<salt>": 256 MiB (N=2^16, r=32), like busybox */
static void new_setting(char *out, size_t outlen)
{
	yescrypt_params_t p = { .flags = YESCRYPT_DEFAULTS, .N = 65536, .r = 32, .p = 1 };
	uint8_t salt[16];

	read_random(salt, sizeof(salt));
	if (!yescrypt_encode_params_r(&p, salt, sizeof(salt), (uint8_t *)out, outlen))
		die("cannot encode yescrypt setting");
	if (strncmp(out, "$y$jDT$", 7) != 0)
		die("unexpected yescrypt setting %s", out);
}

/* Write atomically (KEYFILE.new + rename); excl: refuse to replace */
static void write_keyfile(const char *kf, const char *pass, int excl)
{
	char setting[64], line[256], tmp[4096];
	uint8_t mask[KEY_SIZE], wrapped[KEY_SIZE];
	int fd, len;

	new_setting(setting, sizeof(setting));
	make_mask(pass, setting, mask);
	xor_key(wrapped, master, mask);
	wipe(mask, sizeof(mask));
	len = snprintf(line, sizeof(line), MAGIC " %s ", setting);
	for (int i = 0; i < KEY_SIZE; i++)
		len += snprintf(line + len, sizeof(line) - len, "%02x", wrapped[i]);
	line[len++] = '\n';

	if (snprintf(tmp, sizeof(tmp), "%s.new", kf) >= (int)sizeof(tmp))
		die("path too long");
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		die_errno(tmp);
	if (write(fd, line, len) != len || fsync(fd) != 0)
		die_errno(tmp);
	close(fd);
	if (excl && access(kf, F_OK) == 0) {
		unlink(tmp);
		die("%s exists", kf);
	}
	if (rename(tmp, kf) != 0)
		die_errno("rename");
}

/* ---- kernel ioctls -------------------------------------------------- */

static void spec_id(struct fscrypt_key_specifier *s, const uint8_t id[ID_SIZE])
{
	s->type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
	memcpy(s->u.identifier, id, ID_SIZE);
}

static void dir_id(int fd, uint8_t id[ID_SIZE])
{
	struct fscrypt_get_policy_ex_arg a;

	memset(&a, 0, sizeof(a));
	a.policy_size = sizeof(a.policy);
	if (ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY_EX, &a) != 0) {
		if (errno == ENODATA)
			die("directory is not encrypted");
		die_errno("get policy");
	}
	if (a.policy.version != FSCRYPT_POLICY_V2)
		die("not a v2 policy");
	memcpy(id, a.policy.v2.master_key_identifier, ID_SIZE);
}

static void add_key(int fd, uint8_t id[ID_SIZE])
{
	size_t sz = sizeof(struct fscrypt_add_key_arg) + KEY_SIZE;
	struct fscrypt_add_key_arg *a = calloc(1, sz);

	if (!a)
		die("out of memory");
	a->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
	a->raw_size = KEY_SIZE;
	memcpy(a->raw, master, KEY_SIZE);
	if (ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, a) != 0) {
		wipe(a, sz);
		die_errno("add key");
	}
	memcpy(id, a->key_spec.u.identifier, ID_SIZE);
	wipe(a, sz);
	free(a);
}

/* Returns removal_status_flags, or -1 with errno set */
static int remove_key(int fd, const uint8_t id[ID_SIZE])
{
	struct fscrypt_remove_key_arg r;

	memset(&r, 0, sizeof(r));
	spec_id(&r.key_spec, id);
	if (ioctl(fd, FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS, &r) != 0)
		return -1;
	return r.removal_status_flags;
}

/* Our fd on DIR keeps it busy: use the parent (same fs) to remove the key */
static int release_dir(int fd, const char *dir)
{
	char up[4096];
	struct stat sd, sp;
	int pfd;

	snprintf(up, sizeof(up), "%s/..", dir);
	pfd = open(up, O_RDONLY | O_DIRECTORY);
	if (pfd >= 0 && fstat(fd, &sd) == 0 && fstat(pfd, &sp) == 0
	 && sd.st_dev == sp.st_dev) {
		close(fd);
		return pfd;
	}
	if (pfd >= 0)
		close(pfd);
	return fd;
}

static int key_status(int fd, const uint8_t id[ID_SIZE])
{
	struct fscrypt_get_key_status_arg s;

	memset(&s, 0, sizeof(s));
	spec_id(&s.key_spec, id);
	if (ioctl(fd, FS_IOC_GET_ENCRYPTION_KEY_STATUS, &s) != 0)
		die_errno("key status");
	return s.status;
}

/* Unmask with the passphrase, check against DIR; leaves the key added */
static void unlock_with(int fd, const char *kf, const char *pass)
{
	char setting[64];
	uint8_t wrapped[KEY_SIZE], mask[KEY_SIZE], want[ID_SIZE], got[ID_SIZE];

	read_keyfile(kf, setting, wrapped);
	dir_id(fd, want);
	make_mask(pass, setting, mask);
	xor_key(master, wrapped, mask);
	wipe(mask, sizeof(mask));
	add_key(fd, got);
	if (memcmp(got, want, ID_SIZE) != 0) {
		remove_key(fd, got);
		die("wrong passphrase");
	}
}

int main(int argc, char **argv)
{
	char *dir, *kf, *pass;
	uint8_t id[ID_SIZE];
	int fd, st;
	size_t l;

	if (argc == 2 && (!strcmp(argv[1], "-V") || !strcmp(argv[1], "--version"))) {
		puts(VERSION);
		return 0;
	}
	if (argc < 3 || argc > 4)
		usage();
	dir = strdup(argv[2]);
	while ((l = strlen(dir)) > 1 && dir[l - 1] == '/')
		dir[l - 1] = '\0';
	if (argc == 4) {
		kf = argv[3];
	} else {
		kf = malloc(strlen(dir) + 7);
		sprintf(kf, "%s.fskey", dir);
	}
	fd = open(dir, O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		die_errno(dir);

	if (!strcmp(argv[1], "init")) {
		struct fscrypt_policy_v2 p;

		if (access(kf, F_OK) == 0)
			die("%s exists", kf);
		pass = get_new_pass("FSCRYPT_PASSPHRASE");
		read_random(master, KEY_SIZE);
		add_key(fd, id);
		write_keyfile(kf, pass, 1);
		free_pass(pass);
		memset(&p, 0, sizeof(p));
		p.version = FSCRYPT_POLICY_V2;
		p.contents_encryption_mode = FSCRYPT_MODE_AES_256_XTS;
		p.filenames_encryption_mode = FSCRYPT_MODE_AES_256_CTS;
		p.flags = FSCRYPT_POLICY_FLAGS_PAD_32;
		memcpy(p.master_key_identifier, id, ID_SIZE);
		if (ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, &p) != 0) {
			int e = errno;
			unlink(kf);
			remove_key(fd, id);
			errno = e;
			die_errno("set policy (directory must be empty, fs needs -O encrypt)");
		}
		puts("encrypted and unlocked");
	} else if (!strcmp(argv[1], "unlock")) {
		dir_id(fd, id);
		if (key_status(fd, id) == FSCRYPT_KEY_STATUS_PRESENT) {
			puts("already unlocked");
		} else {
			pass = get_pass("FSCRYPT_PASSPHRASE", "Passphrase: ");
			unlock_with(fd, kf, pass);
			free_pass(pass);
			puts("unlocked");
		}
	} else if (!strcmp(argv[1], "lock")) {
		dir_id(fd, id);
		fd = release_dir(fd, dir);
		st = remove_key(fd, id);
		if (st < 0) {
			if (errno != ENOKEY)
				die_errno("remove key");
			puts("already locked");
		} else if (st & FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY) {
			die("files still in use: close them and run lock again");
		} else {
			puts("locked");
		}
	} else if (!strcmp(argv[1], "passwd")) {
		int was_locked;

		dir_id(fd, id);
		was_locked = key_status(fd, id) != FSCRYPT_KEY_STATUS_PRESENT;
		pass = get_pass("FSCRYPT_PASSPHRASE", "Old passphrase: ");
		unlock_with(fd, kf, pass);
		free_pass(pass);
		pass = get_new_pass("FSCRYPT_NEWPASS");
		write_keyfile(kf, pass, 0);
		free_pass(pass);
		if (was_locked)
			remove_key(release_dir(fd, dir), id);
		puts("passphrase changed");
	} else if (!strcmp(argv[1], "status")) {
		dir_id(fd, id);
		st = key_status(fd, id);
		puts(st == FSCRYPT_KEY_STATUS_PRESENT ? "unlocked"
		   : st == FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED ? "partially locked (files in use)"
		   : "locked");
	} else {
		usage();
	}
	wipe(master, KEY_SIZE);
	return 0;
}
